import ConnectedIcon from "@mui/icons-material/CheckCircle";
import DisconnectedIcon from "@mui/icons-material/ErrorOutline";
import MenuIcon from "@mui/icons-material/Menu";
import RefreshIcon from "@mui/icons-material/Refresh";
import {
  AppBar,
  Box,
  Chip,
  IconButton,
  Toolbar,
  Tooltip,
  Typography,
} from "@mui/material";

import type { BackendHealthState } from "../../hooks/useBackendHealth";

interface HeaderProps {
  title: string;
  healthState: BackendHealthState;
  onOpenMobileNav: () => void;
}

export function Header({ title, healthState, onOpenMobileNav }: HeaderProps) {
  const { health, loading, error, refresh } = healthState;

  const connectionChip = loading ? (
    <Chip label="Checking API..." size="small" variant="outlined" />
  ) : health ? (
    <Chip
      icon={<ConnectedIcon />}
      label={
        health.nmap_available
          ? "Backend Online · Nmap Ready"
          : "Backend Online · Nmap Missing"
      }
      color={health.nmap_available ? "success" : "warning"}
      size="small"
      variant="outlined"
    />
  ) : (
    <Tooltip title={error ?? "Backend unreachable"}>
      <Chip
        icon={<DisconnectedIcon />}
        label="Backend Offline"
        color="error"
        size="small"
        variant="outlined"
      />
    </Tooltip>
  );

  return (
    <AppBar
      position="sticky"
      color="inherit"
      elevation={0}
      sx={{
        borderBottom: 1,
        borderColor: "divider",
        bgcolor: "background.paper",
      }}
    >
      <Toolbar sx={{ gap: 1.5, minHeight: 64 }}>
        <IconButton
          edge="start"
          onClick={onOpenMobileNav}
          aria-label="Open navigation menu"
          sx={{ display: { md: "none" } }}
        >
          <MenuIcon />
        </IconButton>

        <Box sx={{ flexGrow: 1, minWidth: 0 }}>
          <Typography variant="h6" noWrap>
            {title}
          </Typography>
        </Box>

        <Chip
          label="Local Session"
          size="small"
          variant="outlined"
          sx={{ display: { xs: "none", sm: "inline-flex" } }}
        />

        {connectionChip}

        <Tooltip title="Refresh backend health">
          <IconButton size="small" onClick={refresh} aria-label="Refresh health">
            <RefreshIcon fontSize="small" />
          </IconButton>
        </Tooltip>
      </Toolbar>
    </AppBar>
  );
}
