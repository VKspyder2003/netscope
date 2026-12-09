import ReportsIcon from "@mui/icons-material/Assessment";
import DownloadIcon from "@mui/icons-material/Download";
import OpenIcon from "@mui/icons-material/OpenInNew";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  Chip,
  CircularProgress,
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
import { fetchAllReports } from "../../services/reportService";
import type { ReportItem } from "../../types/api";

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function ReportsPage() {
  const navigate = useNavigate();
  const [reports, setReports] = useState<ReportItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    async function loadReports() {
      setLoading(true);
      try {
        const res = await fetchAllReports();
        if (active) {
          setReports(res.reports);
          setError(null);
        }
      } catch (err) {
        if (active) {
          setError(
            err instanceof Error ? err.message : "Failed to load generated reports"
          );
        }
      } finally {
        if (active) setLoading(false);
      }
    }
    void loadReports();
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
    return <Alert severity="error">{error}</Alert>;
  }

  if (reports.length === 0) {
    return (
      <EmptyState
        icon={<ReportsIcon fontSize="large" />}
        title="No generated reports found"
        description="Reports exported into reports_generated/<target>/<timestamp>_IST/ from scans or XML imports will appear here for viewing and download."
        actionLabel="Create Assessment"
        onAction={() => navigate("/scans/new")}
      />
    );
  }

  return (
    <Card>
      <CardContent>
        <Typography variant="h6" gutterBottom>
          Generated Reports ({reports.length})
        </Typography>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
          Organized by target and IST timestamp inside <code>reports_generated/</code>.
        </Typography>

        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Target</TableCell>
                <TableCell>Run Timestamp</TableCell>
                <TableCell>Filename</TableCell>
                <TableCell>Format</TableCell>
                <TableCell align="right">Size</TableCell>
                <TableCell align="right">Actions</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {reports.map((report) => (
                <TableRow key={report.report_id} hover>
                  <TableCell>
                    <Typography variant="body2" fontWeight={600}>
                      {report.target}
                    </Typography>
                    {report.scan_id ? (
                      <Typography variant="caption" color="text.secondary">
                        Scan: {report.scan_id}
                      </Typography>
                    ) : null}
                  </TableCell>
                  <TableCell>{report.timestamp_folder}</TableCell>
                  <TableCell>
                    <code>{report.filename}</code>
                  </TableCell>
                  <TableCell>
                    <Chip
                      label={report.format.toUpperCase()}
                      size="small"
                      color={report.format === "html" ? "primary" : "default"}
                      variant="outlined"
                    />
                  </TableCell>
                  <TableCell align="right">{formatBytes(report.size_bytes)}</TableCell>
                  <TableCell align="right">
                    <Stack direction="row" spacing={1} justifyContent="flex-end">
                      {report.view_url ? (
                        <Button
                          size="small"
                          variant="outlined"
                          startIcon={<OpenIcon />}
                          component="a"
                          href={report.view_url}
                          target="_blank"
                          rel="noopener noreferrer"
                        >
                          Open HTML
                        </Button>
                      ) : null}
                      <Button
                        size="small"
                        variant="contained"
                        startIcon={<DownloadIcon />}
                        component="a"
                        href={report.download_url}
                        download={report.filename}
                      >
                        Download
                      </Button>
                    </Stack>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </CardContent>
    </Card>
  );
}
