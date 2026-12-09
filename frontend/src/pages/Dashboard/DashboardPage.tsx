import ReportsIcon from "@mui/icons-material/Assessment";
import HostsIcon from "@mui/icons-material/Dns";
import ScanIcon from "@mui/icons-material/Radar";
import FindingsIcon from "@mui/icons-material/Shield";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CircularProgress,
  Grid,
  LinearProgress,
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
import { useNavigate } from "react-router-dom";

import { EmptyState } from "../../components/common/EmptyState";
import { SeverityChip } from "../../components/common/SeverityChip";
import { StatusChip } from "../../components/common/StatusChip";
import { fetchAllReports } from "../../services/reportService";
import { fetchScans } from "../../services/scanService";
import { SEVERITY_PALETTE } from "../../theme/theme";
import type { ReportItem, ScanListItem, SeverityLevel } from "../../types/api";

const SEVERITY_ORDER: SeverityLevel[] = [
  "Critical",
  "High",
  "Medium",
  "Low",
  "Informational",
];

export function DashboardPage() {
  const navigate = useNavigate();
  const [scans, setScans] = useState<ScanListItem[]>([]);
  const [reports, setReports] = useState<ReportItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    async function loadDashboard() {
      setLoading(true);
      try {
        const [scanRes, reportRes] = await Promise.all([
          fetchScans(),
          fetchAllReports(),
        ]);
        if (!active) return;
        setScans(scanRes.scans);
        setReports(reportRes.reports);
        setError(null);
      } catch (err) {
        if (!active) return;
        setError(
          err instanceof Error ? err.message : "Failed to load dashboard data"
        );
      } finally {
        if (active) setLoading(false);
      }
    }
    void loadDashboard();
    return () => {
      active = false;
    };
  }, []);

  if (loading) {
    return (
      <Box sx={{ display: "flex", justifyContent: "center", py: 8 }}>
        <CircularProgress />
      </Box>
    );
  }

  if (error) {
    return (
      <Alert severity="error" sx={{ mb: 2 }}>
        Unable to load dashboard metrics from backend: {error}
      </Alert>
    );
  }

  const totalHosts = scans.reduce((acc, s) => acc + s.hosts_count, 0);
  const totalOpenPorts = scans.reduce((acc, s) => acc + s.open_ports_count, 0);
  const totalFindings = scans.reduce((acc, s) => acc + s.findings_count, 0);

  const severityTotals: Record<SeverityLevel, number> = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Informational: 0,
  };
  for (const scan of scans) {
    for (const sev of SEVERITY_ORDER) {
      severityTotals[sev] += scan.severity_counts[sev] ?? 0;
    }
  }

  if (scans.length === 0) {
    return (
      <Stack spacing={3}>
        <EmptyState
          icon={<ScanIcon fontSize="large" />}
          title="No security assessments in this session yet"
          description="Launch an authorized Nmap scan or import an existing Nmap XML file to inspect hosts, open ports, security findings, and downloadable reports."
          actionLabel="Start First Scan"
          onAction={() => navigate("/scans/new")}
        />
        {reports.length > 0 ? (
          <Alert
            severity="info"
            action={
              <Button size="small" onClick={() => navigate("/reports")}>
                View Reports
              </Button>
            }
          >
            {reports.length} previously generated report artifact(s) are available on disk in reports_generated/.
          </Alert>
        ) : null}
      </Stack>
    );
  }

  return (
    <Stack spacing={3}>
      <Grid container spacing={2.5}>
        <Grid item xs={12} sm={6} md={3}>
          <Card>
            <CardContent>
              <Stack direction="row" justifyContent="space-between" alignItems="center">
                <Typography variant="overline" color="text.secondary">
                  Hosts Scanned
                </Typography>
                <HostsIcon color="primary" fontSize="small" />
              </Stack>
              <Typography variant="h4" sx={{ mt: 0.5 }}>
                {totalHosts}
              </Typography>
              <Typography variant="caption" color="text.secondary">
                Across {scans.length} session scan(s)
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} sm={6} md={3}>
          <Card>
            <CardContent>
              <Stack direction="row" justifyContent="space-between" alignItems="center">
                <Typography variant="overline" color="text.secondary">
                  Open Ports
                </Typography>
                <ScanIcon color="primary" fontSize="small" />
              </Stack>
              <Typography variant="h4" sx={{ mt: 0.5 }}>
                {totalOpenPorts}
              </Typography>
              <Typography variant="caption" color="text.secondary">
                Confirmed open services
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} sm={6} md={3}>
          <Card>
            <CardContent>
              <Stack direction="row" justifyContent="space-between" alignItems="center">
                <Typography variant="overline" color="text.secondary">
                  Security Findings
                </Typography>
                <FindingsIcon color="primary" fontSize="small" />
              </Stack>
              <Typography variant="h4" sx={{ mt: 0.5 }}>
                {totalFindings}
              </Typography>
              <Typography variant="caption" color="text.secondary">
                Risks, observations &amp; coverage gaps
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} sm={6} md={3}>
          <Card>
            <CardContent>
              <Stack direction="row" justifyContent="space-between" alignItems="center">
                <Typography variant="overline" color="text.secondary">
                  Stored Reports
                </Typography>
                <ReportsIcon color="primary" fontSize="small" />
              </Stack>
              <Typography variant="h4" sx={{ mt: 0.5 }}>
                {reports.length}
              </Typography>
              <Typography variant="caption" color="text.secondary">
                Available in reports_generated/
              </Typography>
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      <Grid container spacing={2.5}>
        <Grid item xs={12} md={5}>
          <Card sx={{ height: "100%" }}>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                Findings by Severity
              </Typography>
              <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
                Aggregated across analyzed assessments in the current backend session.
              </Typography>
              <Stack spacing={2}>
                {SEVERITY_ORDER.map((severity) => {
                  const count = severityTotals[severity];
                  const pct =
                    totalFindings > 0 ? Math.round((count / totalFindings) * 100) : 0;
                  return (
                    <Box key={severity}>
                      <Stack
                        direction="row"
                        justifyContent="space-between"
                        alignItems="center"
                        sx={{ mb: 0.5 }}
                      >
                        <SeverityChip severity={severity} />
                        <Typography variant="body2" fontWeight={600}>
                          {count}
                        </Typography>
                      </Stack>
                      <LinearProgress
                        variant="determinate"
                        value={pct}
                        sx={{
                          height: 7,
                          borderRadius: 4,
                          bgcolor: "action.hover",
                          "& .MuiLinearProgress-bar": {
                            bgcolor: SEVERITY_PALETTE[severity].solid,
                          },
                        }}
                      />
                    </Box>
                  );
                })}
              </Stack>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={7}>
          <Card sx={{ height: "100%" }}>
            <CardContent>
              <Stack
                direction="row"
                justifyContent="space-between"
                alignItems="center"
                sx={{ mb: 2 }}
              >
                <Box>
                  <Typography variant="h6">Recent Scan Activity</Typography>
                  <Typography variant="body2" color="text.secondary">
                    Latest assessments in the current session.
                  </Typography>
                </Box>
                <Button
                  size="small"
                  variant="contained"
                  onClick={() => navigate("/scans/new")}
                >
                  New Scan
                </Button>
              </Stack>

              <TableContainer>
                <Table size="small">
                  <TableHead>
                    <TableRow>
                      <TableCell>Scan ID</TableCell>
                      <TableCell>Target</TableCell>
                      <TableCell>Status</TableCell>
                      <TableCell align="right">Hosts</TableCell>
                      <TableCell align="right">Findings</TableCell>
                      <TableCell align="right">Action</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {scans.slice(0, 8).map((scan) => (
                      <TableRow key={scan.scan_id} hover>
                        <TableCell>
                          <Typography variant="body2" fontWeight={600}>
                            {scan.scan_id}
                          </Typography>
                          <Typography variant="caption" color="text.secondary">
                            {scan.source_type === "xml_import" ? "XML Import" : "Live Scan"}
                          </Typography>
                        </TableCell>
                        <TableCell>
                          <Typography variant="body2">{scan.target}</Typography>
                          {scan.selected_ip ? (
                            <Typography variant="caption" color="text.secondary">
                              IP: {scan.selected_ip}
                            </Typography>
                          ) : null}
                        </TableCell>
                        <TableCell>
                          <StatusChip status={scan.status} />
                        </TableCell>
                        <TableCell align="right">{scan.hosts_count}</TableCell>
                        <TableCell align="right">{scan.findings_count}</TableCell>
                        <TableCell align="right">
                          <Button
                            size="small"
                            disabled={scan.status !== "completed"}
                            onClick={() =>
                              navigate(`/hosts?scanId=${encodeURIComponent(scan.scan_id)}`)
                            }
                          >
                            Inspect
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </TableContainer>
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Stack>
  );
}
