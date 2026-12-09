import FindingsIcon from "@mui/icons-material/Shield";
import {
  Alert,
  Box,
  Card,
  CardContent,
  Chip,
  CircularProgress,
  Divider,
  FormControl,
  Grid,
  InputLabel,
  MenuItem,
  Select,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { useEffect, useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";

import { EmptyState } from "../../components/common/EmptyState";
import { SeverityChip } from "../../components/common/SeverityChip";
import { fetchScanFindings } from "../../services/resultService";
import { fetchScans } from "../../services/scanService";
import type { FindingsListResponse, ScanListItem } from "../../types/api";

export function FindingsPage() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const requestedScanId = searchParams.get("scanId");

  const [completedScans, setCompletedScans] = useState<ScanListItem[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string>("");
  const [findingsData, setFindingsData] = useState<FindingsListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [searchQuery, setSearchQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [typeFilter, setTypeFilter] = useState("ALL");
  const [categoryFilter, setCategoryFilter] = useState("ALL");
  const [hostFilter, setHostFilter] = useState("ALL");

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
          setError(err instanceof Error ? err.message : "Failed to load scans");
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
      setFindingsData(null);
      return;
    }
    let active = true;
    async function loadFindings() {
      try {
        const res = await fetchScanFindings(selectedScanId);
        if (active) {
          setFindingsData(res);
          setError(null);
        }
      } catch (err) {
        if (active) {
          setError(
            err instanceof Error ? err.message : "Failed to load security findings"
          );
        }
      }
    }
    void loadFindings();
    return () => {
      active = false;
    };
  }, [selectedScanId]);

  const categories = useMemo(() => {
    if (!findingsData) return [];
    return Array.from(new Set(findingsData.findings.map((f) => f.category))).sort();
  }, [findingsData]);

  const hosts = useMemo(() => {
    if (!findingsData) return [];
    return Array.from(
      new Set(findingsData.findings.map((f) => f.affected_host))
    ).sort();
  }, [findingsData]);

  const filteredFindings = useMemo(() => {
    if (!findingsData) return [];
    const query = searchQuery.trim().toLowerCase();
    return findingsData.findings.filter((finding) => {
      if (severityFilter !== "ALL" && finding.severity !== severityFilter) {
        return false;
      }
      if (typeFilter !== "ALL" && finding.finding_type !== typeFilter) {
        return false;
      }
      if (categoryFilter !== "ALL" && finding.category !== categoryFilter) {
        return false;
      }
      if (hostFilter !== "ALL" && finding.affected_host !== hostFilter) {
        return false;
      }
      if (
        query &&
        !finding.title.toLowerCase().includes(query) &&
        !finding.rule_id.toLowerCase().includes(query)
      ) {
        return false;
      }
      return true;
    });
  }, [
    findingsData,
    searchQuery,
    severityFilter,
    typeFilter,
    categoryFilter,
    hostFilter,
  ]);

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
        icon={<FindingsIcon fontSize="large" />}
        title="No analyzed scans available"
        description="Complete a scan with security analysis enabled or import an Nmap XML file to review findings and remediation recommendations."
        actionLabel="Start New Scan"
        onAction={() => navigate("/scans/new")}
      />
    );
  }

  return (
    <Stack spacing={3}>
      <Card>
        <CardContent>
          <Grid container spacing={2} alignItems="center">
            <Grid item xs={12} md={5}>
              <FormControl fullWidth size="small">
                <InputLabel id="findings-scan-select">Select Scan</InputLabel>
                <Select
                  labelId="findings-scan-select"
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
                      {scan.scan_id} — {scan.target} ({scan.findings_count} finding(s))
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>
            </Grid>

            {findingsData?.summary ? (
              <Grid item xs={12} md={7}>
                <Typography variant="body2" color="text.secondary">
                  {findingsData.summary.overall_assessment}
                </Typography>
              </Grid>
            ) : null}
          </Grid>

          <Divider sx={{ my: 2 }} />

          <Grid container spacing={2}>
            <Grid item xs={12} sm={6} md={3}>
              <TextField
                fullWidth
                size="small"
                label="Search title or rule ID"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
            </Grid>
            <Grid item xs={6} sm={3} md={2}>
              <FormControl fullWidth size="small">
                <InputLabel id="filter-severity">Severity</InputLabel>
                <Select
                  labelId="filter-severity"
                  label="Severity"
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value)}
                >
                  <MenuItem value="ALL">All</MenuItem>
                  <MenuItem value="Critical">Critical</MenuItem>
                  <MenuItem value="High">High</MenuItem>
                  <MenuItem value="Medium">Medium</MenuItem>
                  <MenuItem value="Low">Low</MenuItem>
                  <MenuItem value="Informational">Informational</MenuItem>
                </Select>
              </FormControl>
            </Grid>
            <Grid item xs={6} sm={3} md={2}>
              <FormControl fullWidth size="small">
                <InputLabel id="filter-type">Type</InputLabel>
                <Select
                  labelId="filter-type"
                  label="Type"
                  value={typeFilter}
                  onChange={(e) => setTypeFilter(e.target.value)}
                >
                  <MenuItem value="ALL">All</MenuItem>
                  <MenuItem value="Risk">Risk</MenuItem>
                  <MenuItem value="Observation">Observation</MenuItem>
                  <MenuItem value="Coverage Gap">Coverage Gap</MenuItem>
                </Select>
              </FormControl>
            </Grid>
            <Grid item xs={6} sm={6} md={2.5}>
              <FormControl fullWidth size="small">
                <InputLabel id="filter-category">Category</InputLabel>
                <Select
                  labelId="filter-category"
                  label="Category"
                  value={categoryFilter}
                  onChange={(e) => setCategoryFilter(e.target.value)}
                >
                  <MenuItem value="ALL">All</MenuItem>
                  {categories.map((cat) => (
                    <MenuItem key={cat} value={cat}>
                      {cat}
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>
            </Grid>
            <Grid item xs={6} sm={6} md={2.5}>
              <FormControl fullWidth size="small">
                <InputLabel id="filter-host">Host</InputLabel>
                <Select
                  labelId="filter-host"
                  label="Host"
                  value={hostFilter}
                  onChange={(e) => setHostFilter(e.target.value)}
                >
                  <MenuItem value="ALL">All</MenuItem>
                  {hosts.map((host) => (
                    <MenuItem key={host} value={host}>
                      {host}
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>
            </Grid>
          </Grid>
        </CardContent>
      </Card>

      {findingsData && !findingsData.analyzed ? (
        <Alert severity="info">
          Security analysis was disabled for this scan.
        </Alert>
      ) : filteredFindings.length === 0 ? (
        <EmptyState
          icon={<FindingsIcon fontSize="large" />}
          title="No matching findings"
          description="No findings matched the current filters or this scan produced zero findings."
        />
      ) : (
        <Stack spacing={2}>
          {filteredFindings.map((finding) => (
            <Card key={finding.id}>
              <CardContent>
                <Stack
                  direction={{ xs: "column", sm: "row" }}
                  justifyContent="space-between"
                  alignItems={{ xs: "flex-start", sm: "center" }}
                  spacing={1}
                  sx={{ mb: 1.5 }}
                >
                  <Typography variant="h6">{finding.title}</Typography>
                  <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
                    <SeverityChip severity={finding.severity} />
                    <Chip label={finding.finding_type} size="small" variant="outlined" />
                    <Chip label={`Confidence: ${finding.confidence}`} size="small" variant="outlined" />
                    <Chip label={finding.priority_group} size="small" />
                  </Stack>
                </Stack>

                <Typography variant="caption" color="text.secondary" sx={{ display: "block", mb: 1.5 }}>
                  Rule: <strong>{finding.rule_id}</strong> · Category: {finding.category} ·
                  Host: <strong>{finding.affected_host}</strong> · Ports:{" "}
                  {finding.affected_ports.length > 0
                    ? finding.affected_ports
                        .map((p) => `${p.port}/${p.protocol}`)
                        .join(", ")
                    : "Host-level"}
                </Typography>

                <Typography variant="body2" sx={{ mb: 1.5 }}>
                  {finding.description}
                </Typography>

                {finding.potential_impact ? (
                  <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>
                    <strong>Potential Impact:</strong> {finding.potential_impact}
                  </Typography>
                ) : null}

                <Box sx={{ mb: 1.5 }}>
                  <Typography variant="subtitle2" gutterBottom>
                    Supporting Evidence
                  </Typography>
                  <Box
                    component="ul"
                    sx={{ m: 0, pl: 2.5, color: "text.secondary", fontSize: "0.875rem" }}
                  >
                    {finding.evidence.map((item) => (
                      <li key={item}>
                        <code>{item}</code>
                      </li>
                    ))}
                  </Box>
                </Box>

                <Alert severity="info" icon={false}>
                  <strong>Recommendation:</strong> {finding.recommendation}
                </Alert>
              </CardContent>
            </Card>
          ))}
        </Stack>
      )}
    </Stack>
  );
}
