import {
  Alert,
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
  TextField,
  Typography,
} from "@mui/material";
import { useState } from "react";

import type { BackendHealthState } from "../../hooks/useBackendHealth";

const UI_PREFS_KEY = "netscope_ui_preferences";

interface SettingsPageProps {
  healthState: BackendHealthState;
  themeMode: "light" | "dark";
  onChangeThemeMode: (mode: "light" | "dark") => void;
}

export function SettingsPage({
  healthState,
  themeMode,
  onChangeThemeMode,
}: SettingsPageProps) {
  const { health } = healthState;

  const [defaultPorts, setDefaultPorts] = useState(() => {
    try {
      const saved = window.localStorage.getItem(UI_PREFS_KEY);
      if (saved) {
        return (JSON.parse(saved) as { ports?: string }).ports || "22,80,443,8000";
      }
    } catch {
      // Ignore invalid localStorage
    }
    return health?.default_ports ?? "22,80,443,8000";
  });
  const [osDetection, setOsDetection] = useState(false);
  const [analyze, setAnalyze] = useState(true);
  const [reportFormat, setReportFormat] = useState<"html" | "json" | "none">("html");
  const [savedBanner, setSavedBanner] = useState(false);

  function persistBrowserDefaults(next: {
    ports: string;
    osDetection: boolean;
    analyze: boolean;
    reportFormat: "html" | "json" | "none";
  }) {
    try {
      window.localStorage.setItem(UI_PREFS_KEY, JSON.stringify(next));
      setSavedBanner(true);
    } catch {
      setSavedBanner(false);
    }
  }

  return (
    <Stack spacing={3}>
      <Card>
        <CardContent>
          <Typography variant="h6" gutterBottom>
            Application &amp; Backend Runtime Information
          </Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
            Live configuration reported by the FastAPI backend. Server environment
            settings cannot be modified from the browser.
          </Typography>

          <Grid container spacing={2}>
            <Grid item xs={12} sm={6} md={4}>
              <Typography variant="caption" color="text.secondary">
                Application
              </Typography>
              <Typography variant="body2" fontWeight={600}>
                {health ? `${health.app_name} v${health.version}` : "Backend unreachable"}
              </Typography>
            </Grid>
            <Grid item xs={12} sm={6} md={4}>
              <Typography variant="caption" color="text.secondary">
                Nmap Executable
              </Typography>
              <Typography variant="body2" fontWeight={600}>
                {health
                  ? health.nmap_available
                    ? health.nmap_path ?? "Available"
                    : "Not installed on host"
                  : "Unknown"}
              </Typography>
            </Grid>
            <Grid item xs={12} sm={6} md={4}>
              <Typography variant="caption" color="text.secondary">
                Reports Output Directory
              </Typography>
              <Typography variant="body2" fontWeight={600}>
                {health?.reports_dir ?? "reports_generated"}
              </Typography>
            </Grid>
            <Grid item xs={12} sm={6} md={4}>
              <Typography variant="caption" color="text.secondary">
                Backend Default Ports
              </Typography>
              <Typography variant="body2">
                {health?.default_ports ?? "22,80,443,8000"}
              </Typography>
            </Grid>
            <Grid item xs={12} sm={6} md={4}>
              <Typography variant="caption" color="text.secondary">
                Backend Timeout / Concurrency
              </Typography>
              <Typography variant="body2">
                {health
                  ? `${health.default_timeout_seconds}s · max ${health.max_concurrent_scans} concurrent`
                  : "120s"}
              </Typography>
            </Grid>
            <Grid item xs={12} sm={6} md={4}>
              <Typography variant="caption" color="text.secondary">
                Job State Persistence
              </Typography>
              <Typography variant="body2">
                In-memory (lost on backend restart; reports remain on disk)
              </Typography>
            </Grid>
          </Grid>
        </CardContent>
      </Card>

      <Card>
        <CardContent>
          <Typography variant="h6" gutterBottom>
            Browser UI Preferences
          </Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
            Stored locally in this browser to pre-fill the New Scan form and switch UI theme.
          </Typography>

          {savedBanner ? (
            <Alert severity="info" sx={{ mb: 2 }}>
              Browser UI defaults updated in localStorage (backend runtime configuration remains unchanged).
            </Alert>
          ) : null}

          <Grid container spacing={2.5}>
            <Grid item xs={12} sm={6}>
              <FormControl fullWidth size="small">
                <InputLabel id="theme-mode-select">Theme Preference</InputLabel>
                <Select
                  labelId="theme-mode-select"
                  label="Theme Preference"
                  value={themeMode}
                  onChange={(e) =>
                    onChangeThemeMode(e.target.value as "light" | "dark")
                  }
                >
                  <MenuItem value="light">Light Theme (Default)</MenuItem>
                  <MenuItem value="dark">Dark Theme</MenuItem>
                </Select>
              </FormControl>
            </Grid>

            <Grid item xs={12} sm={6}>
              <TextField
                fullWidth
                size="small"
                label="Default Scan Ports (UI Pre-fill)"
                value={defaultPorts}
                onChange={(e) => {
                  const val = e.target.value;
                  setDefaultPorts(val);
                  persistBrowserDefaults({
                    ports: val,
                    osDetection,
                    analyze,
                    reportFormat,
                  });
                }}
              />
            </Grid>

            <Grid item xs={12} sm={6}>
              <FormControl fullWidth size="small">
                <InputLabel id="default-report-format">Default Report Format</InputLabel>
                <Select
                  labelId="default-report-format"
                  label="Default Report Format"
                  value={reportFormat}
                  onChange={(e) => {
                    const fmt = e.target.value as "html" | "json" | "none";
                    setReportFormat(fmt);
                    persistBrowserDefaults({
                      ports: defaultPorts,
                      osDetection,
                      analyze,
                      reportFormat: fmt,
                    });
                  }}
                >
                  <MenuItem value="html">Standalone HTML</MenuItem>
                  <MenuItem value="json">Structured JSON</MenuItem>
                  <MenuItem value="none">None</MenuItem>
                </Select>
              </FormControl>
            </Grid>

            <Grid item xs={12} sm={6}>
              <Stack direction="row" spacing={2}>
                <FormControlLabel
                  control={
                    <Checkbox
                      checked={osDetection}
                      onChange={(e) => {
                        const checked = e.target.checked;
                        setOsDetection(checked);
                        persistBrowserDefaults({
                          ports: defaultPorts,
                          osDetection: checked,
                          analyze,
                          reportFormat,
                        });
                      }}
                    />
                  }
                  label="Default OS detection"
                />
                <FormControlLabel
                  control={
                    <Checkbox
                      checked={analyze}
                      onChange={(e) => {
                        const checked = e.target.checked;
                        setAnalyze(checked);
                        persistBrowserDefaults({
                          ports: defaultPorts,
                          osDetection,
                          analyze: checked,
                          reportFormat,
                        });
                      }}
                    />
                  }
                  label="Default security analysis"
                />
              </Stack>
            </Grid>
          </Grid>
        </CardContent>
      </Card>
    </Stack>
  );
}
