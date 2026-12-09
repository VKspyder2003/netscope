import { createTheme } from "@mui/material/styles";

export const SEVERITY_PALETTE = {
  Critical: { bg: "#fef2f2", border: "#fecaca", text: "#7f1d1d", solid: "#991b1b" },
  High: { bg: "#fef2f2", border: "#fca5a5", text: "#b91c1c", solid: "#dc2626" },
  Medium: { bg: "#fffbeb", border: "#fcd34d", text: "#92400e", solid: "#d97706" },
  Low: { bg: "#eff6ff", border: "#93c5fd", text: "#1d4ed8", solid: "#2563eb" },
  Informational: { bg: "#f1f5f9", border: "#cbd5e1", text: "#475569", solid: "#64748b" },
} as const;

export const SIDEBAR_COLORS = {
  background: "#0f172a",
  surfaceHover: "#1e293b",
  activeItem: "#1d4ed8",
  border: "#1e293b",
  textPrimary: "#f8fafc",
  textMuted: "#94a3b8",
} as const;

export function buildNetScopeTheme(mode: "light" | "dark" = "light") {
  const isLight = mode === "light";

  return createTheme({
    palette: {
      mode,
      primary: {
        main: "#0284c7",
        dark: "#0369a1",
        light: "#38bdf8",
      },
      secondary: {
        main: "#0f172a",
      },
      background: {
        default: isLight ? "#f4f6f9" : "#0b1120",
        paper: isLight ? "#ffffff" : "#111827",
      },
      divider: isLight ? "#e2e8f0" : "#1f2937",
      text: {
        primary: isLight ? "#0f172a" : "#f8fafc",
        secondary: isLight ? "#475569" : "#94a3b8",
      },
    },
    shape: {
      borderRadius: 10,
    },
    typography: {
      fontFamily:
        '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif',
      h4: {
        fontWeight: 700,
        letterSpacing: "-0.02em",
      },
      h5: {
        fontWeight: 700,
        letterSpacing: "-0.01em",
      },
      h6: {
        fontWeight: 600,
      },
      subtitle2: {
        fontWeight: 600,
      },
    },
    components: {
      MuiCard: {
        defaultProps: {
          elevation: 0,
        },
        styleOverrides: {
          root: ({ theme }) => ({
            border: `1px solid ${theme.palette.divider}`,
            borderRadius: 12,
          }),
        },
      },
      MuiPaper: {
        defaultProps: {
          elevation: 0,
        },
      },
      MuiButton: {
        styleOverrides: {
          root: {
            textTransform: "none",
            fontWeight: 600,
            borderRadius: 8,
          },
        },
      },
      MuiTableCell: {
        styleOverrides: {
          head: ({ theme }) => ({
            fontWeight: 600,
            backgroundColor: theme.palette.mode === "light" ? "#f8fafc" : "#1e293b",
          }),
        },
      },
    },
  });
}
