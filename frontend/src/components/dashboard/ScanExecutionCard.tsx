import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  Divider,
  Grid,
  LinearProgress,
  Stack,
  Typography,
} from "@mui/material";

import type { ScanStatusResponse } from "../../types/api";
import { StatusChip } from "../common/StatusChip";

const STAGE_LABELS: Record<string, string> = {
  queued: "Waiting in execution queue",
  validating_target: "Validating target and authorization scope",
  nmap_scanning: "Executing Nmap against pinned IP",
  parsing_xml: "Parsing Nmap XML results",
  analyzing_findings: "Running rule-based security analysis",
  generating_reports: "Generating JSON and HTML report artifacts",
  completed: "Assessment completed",
  failed: "Execution failed",
};

interface ScanExecutionCardProps {
  status: ScanStatusResponse;
  onViewHosts?: () => void;
  onViewFindings?: () => void;
  onViewReports?: () => void;
}

export function ScanExecutionCard({
  status,
  onViewHosts,
  onViewFindings,
  onViewReports,
}: ScanExecutionCardProps) {
  const isInFlight = status.status === "queued" || status.status === "running";
  const stageText = STAGE_LABELS[status.stage] ?? status.stage;

  return (
    <Card>
      <CardContent>
        <Stack
          direction={{ xs: "column", sm: "row" }}
          justifyContent="space-between"
          alignItems={{ xs: "flex-start", sm: "center" }}
          spacing={1.5}
          sx={{ mb: 2 }}
        >
          <Box>
            <Typography variant="overline" color="text.secondary">
              Scan Job Execution
            </Typography>
            <Typography variant="h6">{status.scan_id}</Typography>
          </Box>
          <StatusChip status={status.status} size="medium" />
        </Stack>

        {isInFlight ? <LinearProgress sx={{ mb: 2, borderRadius: 1 }} /> : null}

        <Grid container spacing={2} sx={{ mb: 2 }}>
          <Grid item xs={12} sm={6} md={4}>
            <Typography variant="caption" color="text.secondary">
              Target
            </Typography>
            <Typography variant="body2" fontWeight={600}>
              {status.target}
            </Typography>
          </Grid>
          <Grid item xs={12} sm={6} md={4}>
            <Typography variant="caption" color="text.secondary">
              Authorization Scope
            </Typography>
            <Typography variant="body2" fontWeight={600}>
              {status.scope ?? "XML Import"}
            </Typography>
          </Grid>
          <Grid item xs={12} sm={6} md={4}>
            <Typography variant="caption" color="text.secondary">
              Selected / Resolved IP
            </Typography>
            <Typography variant="body2" fontWeight={600}>
              {status.selected_ip ?? "N/A"}
            </Typography>
          </Grid>
          <Grid item xs={12} sm={6} md={4}>
            <Typography variant="caption" color="text.secondary">
              Execution Stage
            </Typography>
            <Typography variant="body2">{stageText}</Typography>
          </Grid>
          <Grid item xs={12} sm={6} md={4}>
            <Typography variant="caption" color="text.secondary">
              Started At
            </Typography>
            <Typography variant="body2">
              {status.started_at ?? "Pending"}
            </Typography>
          </Grid>
          <Grid item xs={12} sm={6} md={4}>
            <Typography variant="caption" color="text.secondary">
              Completed At
            </Typography>
            <Typography variant="body2">
              {status.completed_at ?? "In progress"}
            </Typography>
          </Grid>
        </Grid>

        {status.error ? (
          <Alert severity="error" sx={{ mb: 2 }}>
            {status.error}
          </Alert>
        ) : null}

        {status.status === "completed" ? (
          <>
            <Divider sx={{ my: 2 }} />
            <Stack direction="row" spacing={1.5} flexWrap="wrap" useFlexGap>
              {onViewHosts ? (
                <Button variant="contained" onClick={onViewHosts}>
                  Inspect Hosts &amp; Services
                </Button>
              ) : null}
              {onViewFindings ? (
                <Button variant="outlined" onClick={onViewFindings}>
                  View Security Findings
                </Button>
              ) : null}
              {onViewReports ? (
                <Button variant="outlined" onClick={onViewReports}>
                  Open Reports
                </Button>
              ) : null}
            </Stack>
          </>
        ) : null}
      </CardContent>
    </Card>
  );
}
