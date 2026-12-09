import { Chip } from "@mui/material";

import { SEVERITY_PALETTE } from "../../theme/theme";
import type { SeverityLevel } from "../../types/api";

interface SeverityChipProps {
  severity: SeverityLevel | string;
  size?: "small" | "medium";
}

export function SeverityChip({ severity, size = "small" }: SeverityChipProps) {
  const palette =
    SEVERITY_PALETTE[severity as SeverityLevel] ?? SEVERITY_PALETTE.Informational;

  return (
    <Chip
      label={severity}
      size={size}
      sx={{
        backgroundColor: palette.bg,
        color: palette.text,
        border: `1px solid ${palette.border}`,
        fontWeight: 700,
        fontSize: size === "small" ? "0.75rem" : "0.82rem",
      }}
    />
  );
}
