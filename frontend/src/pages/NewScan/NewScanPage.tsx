import StartIcon from "@mui/icons-material/PlayArrow";
import UploadIcon from "@mui/icons-material/UploadFile";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  Checkbox,
  FormControl,
  FormControlLabel,
  Grid,
  InputLabel,
  MenuItem,
  Select,
  Stack,
  Tab,
  Tabs,
  TextField,
  Typography,
} from "@mui/material";
import { useEffect, useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";

import { ScanExecutionCard } from "../../components/dashboard/ScanExecutionCard";
import { ApiError } from "../../services/apiClient";
import { fetchScanStatus, importXmlScan, startScan } from "../../services/scanService";
import type { ScanStatusResponse } from "../../types/api";

interface NewScanPageProps {
  defaultPorts?: string;
}

const UI_PREFS_KEY = "netscope_ui_preferences";

function readStoredDefaults(): {
  ports: string;
  osDetection: boolean;
  analyze: boolean;
  reportFormat: "html" | "json" | "none";
} {
  try {
    const raw = window.localStorage.getItem(UI_PREFS_KEY);
    if (!raw) {
      return {
        ports: "22,80,443,8000",
        osDetection: false,
        analyze: true,
        reportFormat: "html",
      };
    }
    const parsed = JSON.parse(raw) as Partial<{
      ports: string;
      osDetection: boolean;
      analyze: boolean;
      reportFormat: "html" | "json" | "none";
    }>;
    return {
      ports: parsed.ports || "22,80,443,8000",
      osDetection: Boolean(parsed.osDetection),
      analyze: parsed.analyze !== false,
      reportFormat: parsed.reportFormat || "html",
    };
  } catch {
    return {
      ports: "22,80,443,8000",
      osDetection: false,
      analyze: true,
      reportFormat: "html",
    };
  }
}

export function NewScanPage({ defaultPorts }: NewScanPageProps) {
  const navigate = useNavigate();
  const initial = readStoredDefaults();

  const [modeTab, setModeTab] = useState<"live" | "xml">("live");
  const [target, setTarget] = useState("");
  const [scope, setScope] = useState("");
  const [resolvedIp, setResolvedIp] = useState("");
  const [ports, setPorts] = useState(defaultPorts || initial.ports);
  const [osDetection, setOsDetection] = useState(initial.osDetection);
  const [analyze, setAnalyze] = useState(initial.analyze);
  const [reportFormat, setReportFormat] = useState<"html" | "json" | "none">(
    initial.reportFormat
  );

  const [xmlFile, setXmlFile] = useState<File | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [ambiguousChoices, setAmbiguousChoices] = useState<string[]>([]);
  const [activeStatus, setActiveStatus] = useState<ScanStatusResponse | null>(null);

  useEffect(() => {
    if (!activeStatus) return;
    if (activeStatus.status === "completed" || activeStatus.status === "failed") {
      return;
    }

    let cancelled = false;
    const interval = window.setInterval(async () => {
      try {
        const updated = await fetchScanStatus(activeStatus.scan_id);
        if (!cancelled) {
          setActiveStatus(updated);
        }
      } catch (err) {
        if (!cancelled) {
          setFormError(
            err instanceof Error
              ? err.message
              : "Lost connection while polling scan status"
          );
          window.clearInterval(interval);
        }
      }
    }, 1200);

    return () => {
      cancelled = true;
      window.clearInterval(interval);
    };
  }, [activeStatus]);

  function extractIpChoices(message: string): string[] {
    const match = message.match(/\(([^)]+)\)/);
    if (!match) return [];
    return match[1]
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  }

  async function handleLiveSubmit(event: FormEvent) {
    event.preventDefault();
    setFormError(null);
    setAmbiguousChoices([]);

    const trimmedTarget = target.trim();
    const trimmedScope = scope.trim();

    if (!trimmedTarget) {
      setFormError("Target IP address, hostname, or URL is required.");
      return;
    }
    if (!trimmedScope) {
      setFormError(
        "Authorization scope is required (CIDR network such as 127.0.0.1/32 or exact hostname)."
      );
      return;
    }

    setSubmitting(true);
    try {
      const accepted = await startScan({
        target: trimmedTarget,
        scope: trimmedScope,
        resolved_ip: resolvedIp.trim() || null,
        ports: ports.trim() || null,
        os_detection: osDetection,
        analyze,
        report_format: analyze && reportFormat !== "none" ? reportFormat : null,
      });
      const status = await fetchScanStatus(accepted.scan_id);
      setActiveStatus(status);
    } catch (err) {
      const message =
        err instanceof Error ? err.message : "Failed to submit scan request";
      setFormError(message);
      if (err instanceof ApiError && err.status === 409) {
        setAmbiguousChoices(extractIpChoices(message));
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function handleXmlSubmit(event: FormEvent) {
    event.preventDefault();
    setFormError(null);
    setAmbiguousChoices([]);

    if (!xmlFile) {
      setFormError("Please select an Nmap .xml file to import.");
      return;
    }
    if (!xmlFile.name.toLowerCase().endsWith(".xml")) {
      setFormError("Only .xml Nmap files are supported.");
      return;
    }

    setSubmitting(true);
    try {
      const accepted = await importXmlScan({
        file: xmlFile,
        analyze,
        reportFormat: analyze && reportFormat !== "none" ? reportFormat : null,
      });
      const status = await fetchScanStatus(accepted.scan_id);
      setActiveStatus(status);
    } catch (err) {
      setFormError(
        err instanceof Error ? err.message : "Failed to import XML file"
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Stack spacing={3}>
      <Card>
        <Box sx={{ borderBottom: 1, borderColor: "divider", px: 2 }}>
          <Tabs
            value={modeTab}
            onChange={(_e, val: "live" | "xml") => {
              setModeTab(val);
              setFormError(null);
              setAmbiguousChoices([]);
            }}
          >
            <Tab value="live" label="Live Authorized Scan" />
            <Tab value="xml" label="Import Nmap XML" />
          </Tabs>
        </Box>

        <CardContent>
          {formError ? (
            <Alert severity="error" sx={{ mb: 2.5 }}>
              <Typography variant="body2">{formError}</Typography>
              {ambiguousChoices.length > 0 ? (
                <Stack direction="row" spacing={1} sx={{ mt: 1 }} flexWrap="wrap" useFlexGap>
                  {ambiguousChoices.map((ip) => (
                    <Button
                      key={ip}
                      size="small"
                      variant="outlined"
                      color="inherit"
                      onClick={() => setResolvedIp(ip)}
                    >
                      Use {ip}
                    </Button>
                  ))}
                </Stack>
              ) : null}
            </Alert>
          ) : null}

          {modeTab === "live" ? (
            <Box component="form" onSubmit={handleLiveSubmit} noValidate>
              <Grid container spacing={2.5}>
                <Grid item xs={12} md={6}>
                  <TextField
                    fullWidth
                    required
                    label="Target (IP, Hostname, or HTTP/HTTPS URL)"
                    placeholder="e.g. 127.0.0.1 or https://scanme.nmap.org/"
                    value={target}
                    onChange={(e) => setTarget(e.target.value)}
                    helperText="Single IPv4/IPv6 address, domain name, or http/https URL"
                  />
                </Grid>

                <Grid item xs={12} md={6}>
                  <TextField
                    fullWidth
                    required
                    label="Authorized Scope (CIDR or Exact Hostname)"
                    placeholder="e.g. 127.0.0.1/32 or scanme.nmap.org"
                    value={scope}
                    onChange={(e) => setScope(e.target.value)}
                    helperText="Mandatory authorization boundary verified by the backend"
                  />
                </Grid>

                <Grid item xs={12} md={6}>
                  <TextField
                    fullWidth
                    label="Resolved IP Selection (Optional)"
                    placeholder="Required only if hostname has multiple DNS records"
                    value={resolvedIp}
                    onChange={(e) => setResolvedIp(e.target.value)}
                  />
                </Grid>

                <Grid item xs={12} md={6}>
                  <TextField
                    fullWidth
                    label="Ports / Port Ranges"
                    placeholder="22,80,443,8000"
                    value={ports}
                    onChange={(e) => setPorts(e.target.value)}
                    helperText="Controlled TCP connect & service detection (-sT -sV -n)"
                  />
                </Grid>

                <Grid item xs={12} md={4}>
                  <FormControl fullWidth disabled={!analyze}>
                    <InputLabel id="report-format-label">Report Format</InputLabel>
                    <Select
                      labelId="report-format-label"
                      label="Report Format"
                      value={analyze ? reportFormat : "none"}
                      onChange={(e) =>
                        setReportFormat(e.target.value as "html" | "json" | "none")
                      }
                    >
                      <MenuItem value="html">Standalone HTML Report</MenuItem>
                      <MenuItem value="json">Structured JSON Report</MenuItem>
                      <MenuItem value="none">No Security Report</MenuItem>
                    </Select>
                  </FormControl>
                </Grid>

                <Grid item xs={12} md={8}>
                  <Stack
                    direction={{ xs: "column", sm: "row" }}
                    spacing={2}
                    alignItems={{ xs: "flex-start", sm: "center" }}
                    sx={{ height: "100%" }}
                  >
                    <FormControlLabel
                      control={
                        <Checkbox
                          checked={osDetection}
                          onChange={(e) => setOsDetection(e.target.checked)}
                        />
                      }
                      label="Enable OS detection (-O)"
                    />
                    <FormControlLabel
                      control={
                        <Checkbox
                          checked={analyze}
                          onChange={(e) => setAnalyze(e.target.checked)}
                        />
                      }
                      label="Run security analysis"
                    />
                  </Stack>
                </Grid>

                <Grid item xs={12}>
                  <Button
                    type="submit"
                    variant="contained"
                    size="large"
                    startIcon={<StartIcon />}
                    disabled={submitting}
                  >
                    {submitting ? "Validating & Queuing..." : "Start Scan"}
                  </Button>
                </Grid>
              </Grid>
            </Box>
          ) : (
            <Box component="form" onSubmit={handleXmlSubmit} noValidate>
              <Grid container spacing={2.5}>
                <Grid item xs={12}>
                  <Button
                    component="label"
                    variant="outlined"
                    startIcon={<UploadIcon />}
                  >
                    {xmlFile ? `Selected: ${xmlFile.name}` : "Choose Nmap XML File"}
                    <input
                      hidden
                      type="file"
                      accept=".xml,text/xml,application/xml"
                      onChange={(e) => {
                        const file = e.target.files?.[0] ?? null;
                        setXmlFile(file);
                      }}
                    />
                  </Button>
                  <Typography variant="caption" color="text.secondary" sx={{ ml: 2 }}>
                    Max 5 MB UTF-8 XML produced by Nmap (-oX)
                  </Typography>
                </Grid>

                <Grid item xs={12} md={4}>
                  <FormControl fullWidth disabled={!analyze}>
                    <InputLabel id="xml-report-format-label">
                      Report Format
                    </InputLabel>
                    <Select
                      labelId="xml-report-format-label"
                      label="Report Format"
                      value={analyze ? reportFormat : "none"}
                      onChange={(e) =>
                        setReportFormat(e.target.value as "html" | "json" | "none")
                      }
                    >
                      <MenuItem value="html">Standalone HTML Report</MenuItem>
                      <MenuItem value="json">Structured JSON Report</MenuItem>
                      <MenuItem value="none">No Security Report</MenuItem>
                    </Select>
                  </FormControl>
                </Grid>

                <Grid item xs={12} md={8}>
                  <FormControlLabel
                    control={
                      <Checkbox
                        checked={analyze}
                        onChange={(e) => setAnalyze(e.target.checked)}
                      />
                    }
                    label="Run security analysis on imported scan"
                  />
                </Grid>

                <Grid item xs={12}>
                  <Button
                    type="submit"
                    variant="contained"
                    size="large"
                    startIcon={<UploadIcon />}
                    disabled={submitting}
                  >
                    {submitting ? "Importing..." : "Import & Process XML"}
                  </Button>
                </Grid>
              </Grid>
            </Box>
          )}
        </CardContent>
      </Card>

      {activeStatus ? (
        <ScanExecutionCard
          status={activeStatus}
          onViewHosts={() =>
            navigate(`/hosts?scanId=${encodeURIComponent(activeStatus.scan_id)}`)
          }
          onViewFindings={() =>
            navigate(`/findings?scanId=${encodeURIComponent(activeStatus.scan_id)}`)
          }
          onViewReports={() => navigate("/reports")}
        />
      ) : null}
    </Stack>
  );
}
