import CloseIcon from "@mui/icons-material/Close";
import HostsIcon from "@mui/icons-material/Dns";
import {
  Alert,
  Box,
  Card,
  CardContent,
  Chip,
  CircularProgress,
  Divider,
  Drawer,
  FormControl,
  Grid,
  IconButton,
  InputLabel,
  MenuItem,
  Select,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Typography,
} from "@mui/material";
import { useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";

import { EmptyState } from "../../components/common/EmptyState";
import { StatusChip } from "../../components/common/StatusChip";
import { fetchScanDetail } from "../../services/resultService";
import { fetchScans } from "../../services/scanService";
import type { HostInfo, ScanDetailResponse, ScanListItem } from "../../types/api";

export function HostsPage() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const requestedScanId = searchParams.get("scanId");

  const [completedScans, setCompletedScans] = useState<ScanListItem[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string>("");
  const [detail, setDetail] = useState<ScanDetailResponse | null>(null);
  const [selectedHost, setSelectedHost] = useState<HostInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    async function loadScans() {
      setLoading(true);
      try {
        const res = await fetchScans();
        if (!active) return;
        const done = res.scans.filter((s) => s.status === "completed");
        setCompletedScans(done);
        if (done.length > 0) {
          const match =
            requestedScanId && done.some((s) => s.scan_id === requestedScanId)
              ? requestedScanId
              : done[0].scan_id;
          setSelectedScanId(match);
        }
        setError(null);
      } catch (err) {
        if (active) {
          setError(
            err instanceof Error ? err.message : "Failed to load scan list"
          );
        }
      } finally {
        if (active) setLoading(false);
      }
    }
    void loadScans();
    return () => {
      active = false;
    };
  }, [requestedScanId]);

  useEffect(() => {
    if (!selectedScanId) {
      setDetail(null);
      return;
    }
    let active = true;
    async function loadDetail() {
      try {
        const data = await fetchScanDetail(selectedScanId);
        if (active) {
          setDetail(data);
          setError(null);
        }
      } catch (err) {
        if (active) {
          setError(
            err instanceof Error ? err.message : "Failed to load host results"
          );
        }
      }
    }
    void loadDetail();
    return () => {
      active = false;
    };
  }, [selectedScanId]);

  if (loading) {
    return (
      <Box sx={{ display: "flex", justifyContent: "center", py: 8 }}>
        <CircularProgress />
      </Box>
    );
  }

  if (error) {
    return <Alert severity="error">{error}</Alert>;
  }

  if (completedScans.length === 0) {
    return (
      <EmptyState
        icon={<HostsIcon fontSize="large" />}
        title="No completed scans available"
        description="Run an authorized scan or import an Nmap XML file to inspect discovered hosts, open ports, and services."
        actionLabel="Go to New Scan"
        onAction={() => navigate("/scans/new")}
      />
    );
  }

  return (
    <Stack spacing={3}>
      <Card>
        <CardContent>
          <Grid container spacing={2} alignItems="center">
            <Grid item xs={12} md={6}>
              <FormControl fullWidth size="small">
                <InputLabel id="hosts-scan-select">Select Scan</InputLabel>
                <Select
                  labelId="hosts-scan-select"
                  label="Select Scan"
                  value={selectedScanId}
                  onChange={(e) => {
                    const id = e.target.value;
                    setSelectedScanId(id);
                    setSearchParams({ scanId: id });
                  }}
                >
                  {completedScans.map((scan) => (
                    <MenuItem key={scan.scan_id} value={scan.scan_id}>
                      {scan.scan_id} — {scan.target} ({scan.hosts_count} host(s))
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>
            </Grid>
            {detail ? (
              <Grid item xs={12} md={6}>
                <Stack direction="row" spacing={1.5} flexWrap="wrap" useFlexGap>
                  <Chip label={`Hosts: ${detail.summary.total_hosts} (${detail.summary.hosts_up} up)`} size="small" />
                  <Chip label={`Open Ports: ${detail.summary.open_ports}`} color="primary" variant="outlined" size="small" />
                  <Chip label={`Filtered: ${detail.summary.filtered_ports}`} color="warning" variant="outlined" size="small" />
                </Stack>
              </Grid>
            ) : null}
          </Grid>

          {detail?.target_metadata ? (
            <Alert severity="info" sx={{ mt: 2 }}>
              <strong>User Target:</strong> {detail.target_metadata.original_target}
              {detail.target_metadata.normalized_hostname
                ? ` · Hostname: ${detail.target_metadata.normalized_hostname}`
                : ""}
              {` · Scanned IP: ${detail.target_metadata.scanned_ip} (${detail.target_metadata.authorization_scope_type}: ${detail.target_metadata.authorization_scope})`}
            </Alert>
          ) : null}
        </CardContent>
      </Card>

      {detail ? (
        <Card>
          <CardContent>
            <Typography variant="h6" gutterBottom>
              Discovered Hosts ({detail.hosts.length})
            </Typography>
            <TableContainer>
              <Table size="small">
                <TableHead>
                  <TableRow>
                    <TableCell>IP Address</TableCell>
                    <TableCell>Hostnames (Nmap)</TableCell>
                    <TableCell>Status</TableCell>
                    <TableCell>MAC Address</TableCell>
                    <TableCell>Operating System</TableCell>
                    <TableCell align="right">Open</TableCell>
                    <TableCell align="right">Filtered</TableCell>
                    <TableCell>Services</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {detail.hosts.map((host) => {
                    const macAddr = host.addresses.find((a) => a.addrtype === "mac");
                    const topOs = host.os_matches[0];
                    const openServices = host.ports
                      .filter((p) => p.state === "open" && p.service)
                      .map((p) => `${p.port}/${p.protocol} ${p.service?.name}`);

                    return (
                      <TableRow
                        key={host.primary_address}
                        hover
                        onClick={() => setSelectedHost(host)}
                        sx={{ cursor: "pointer" }}
                      >
                        <TableCell>
                          <Typography variant="body2" fontWeight={600}>
                            {host.primary_address}
                          </Typography>
                        </TableCell>
                        <TableCell>
                          {host.hostnames.length > 0
                            ? host.hostnames.join(", ")
                            : "—"}
                        </TableCell>
                        <TableCell>
                          <StatusChip status={host.status} />
                        </TableCell>
                        <TableCell>
                          {macAddr
                            ? `${macAddr.addr}${macAddr.vendor ? ` (${macAddr.vendor})` : ""}`
                            : "—"}
                        </TableCell>
                        <TableCell>
                          {topOs ? `${topOs.name} (${topOs.accuracy}%)` : "Not identified"}
                        </TableCell>
                        <TableCell align="right">{host.open_ports_count}</TableCell>
                        <TableCell align="right">{host.filtered_ports_count}</TableCell>
                        <TableCell>
                          {openServices.length > 0 ? openServices.join(", ") : "—"}
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </TableContainer>
          </CardContent>
        </Card>
      ) : null}

      <Drawer
        anchor="right"
        open={Boolean(selectedHost)}
        onClose={() => setSelectedHost(null)}
        PaperProps={{ sx: { width: { xs: "100%", sm: 540 }, p: 3 } }}
      >
        {selectedHost ? (
          <Stack spacing={2.5}>
            <Stack direction="row" justifyContent="space-between" alignItems="center">
              <Box>
                <Typography variant="overline" color="text.secondary">
                  Host Details
                </Typography>
                <Typography variant="h6">{selectedHost.primary_address}</Typography>
              </Box>
              <IconButton onClick={() => setSelectedHost(null)} aria-label="Close host details">
                <CloseIcon />
              </IconButton>
            </Stack>

            <Divider />

            <Box>
              <Typography variant="subtitle2" gutterBottom>
                Addresses &amp; Status
              </Typography>
              <Stack spacing={0.5}>
                <Typography variant="body2">
                  Status: <strong>{selectedHost.status}</strong>
                  {selectedHost.status_reason ? ` (${selectedHost.status_reason})` : ""}
                </Typography>
                {selectedHost.addresses.map((addr) => (
                  <Typography key={`${addr.addrtype}-${addr.addr}`} variant="body2">
                    {addr.addrtype.toUpperCase()}: {addr.addr}
                    {addr.vendor ? ` (${addr.vendor})` : ""}
                  </Typography>
                ))}
                <Typography variant="body2">
                  Nmap Hostnames:{" "}
                  {selectedHost.hostnames.length > 0
                    ? selectedHost.hostnames.join(", ")
                    : "None detected"}
                </Typography>
              </Stack>
            </Box>

            {selectedHost.os_matches.length > 0 ? (
              <Box>
                <Typography variant="subtitle2" gutterBottom>
                  OS Matches
                </Typography>
                {selectedHost.os_matches.map((os) => (
                  <Typography key={os.name} variant="body2">
                    {os.name} ({os.accuracy}% accuracy)
                  </Typography>
                ))}
              </Box>
            ) : null}

            <Box>
              <Typography variant="subtitle2" gutterBottom>
                Ports &amp; Services ({selectedHost.ports.length})
              </Typography>
              {selectedHost.ports.length === 0 ? (
                <Typography variant="body2" color="text.secondary">
                  No scanned ports recorded for this host.
                </Typography>
              ) : (
                <TableContainer>
                  <Table size="small">
                    <TableHead>
                      <TableRow>
                        <TableCell>Port</TableCell>
                        <TableCell>State</TableCell>
                        <TableCell>Service</TableCell>
                        <TableCell>Product / Version</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {selectedHost.ports.map((port) => (
                        <TableRow key={`${port.port}-${port.protocol}`}>
                          <TableCell>
                            {port.port}/{port.protocol}
                          </TableCell>
                          <TableCell>
                            <StatusChip status={port.state} />
                          </TableCell>
                          <TableCell>
                            {port.service?.name ?? "—"}
                            {port.service?.tunnel ? ` [${port.service.tunnel}]` : ""}
                          </TableCell>
                          <TableCell>
                            {[port.service?.product, port.service?.version]
                              .filter(Boolean)
                              .join(" ") || "—"}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </TableContainer>
              )}
            </Box>
          </Stack>
        ) : null}
      </Drawer>
    </Stack>
  );
}
