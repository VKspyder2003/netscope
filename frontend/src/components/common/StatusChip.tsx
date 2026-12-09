import { Chip } from "@mui/material";

interface StatusChipProps {
  status: string;
  size?: "small" | "medium";
}

const STATUS_STYLE_MAP: Record<
  string,
  { color: "default" | "primary" | "success" | "error" | "warning"; label: string }
> = {
  queued: { color: "warning", label: "Queued" },
  running: { color: "primary", label: "Running" },
  completed: { color: "success", label: "Completed" },
  failed: { color: "error", label: "Failed" },
  up: { color: "success", label: "Up" },
  down: { color: "default", label: "Down" },
  open: { color: "primary", label: "Open" },
  closed: { color: "default", label: "Closed" },
  filtered: { color: "warning", label: "Filtered" },
};

export function StatusChip({ status, size = "small" }: StatusChipProps) {
  const normalized = status.toLowerCase();
  const config = STATUS_STYLE_MAP[normalized] ?? {
    color: "default" as const,
    label: status,
  };

  return (
    <Chip
      label={config.label}
      color={config.color}
      size={size}
      variant="outlined"
      sx={{ fontWeight: 600 }}
    />
  );
}
