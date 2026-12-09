import ReportsIcon from "@mui/icons-material/Assessment";
import CollapseIcon from "@mui/icons-material/ChevronLeft";
import ExpandIcon from "@mui/icons-material/ChevronRight";
import DashboardIcon from "@mui/icons-material/Dashboard";
import HostsIcon from "@mui/icons-material/Dns";
import ScanIcon from "@mui/icons-material/Radar";
import BrandIcon from "@mui/icons-material/Security";
import SettingsIcon from "@mui/icons-material/Settings";
import FindingsIcon from "@mui/icons-material/Shield";
import {
  Box,
  Divider,
  Drawer,
  IconButton,
  List,
  ListItemButton,
  ListItemIcon,
  ListItemText,
  Tooltip,
  Typography,
} from "@mui/material";
import { useLocation, useNavigate } from "react-router-dom";

import { SIDEBAR_COLORS } from "../../theme/theme";

export const EXPANDED_DRAWER_WIDTH = 248;
export const COLLAPSED_DRAWER_WIDTH = 72;

const NAV_ITEMS = [
  { label: "Dashboard", path: "/", icon: <DashboardIcon /> },
  { label: "New Scan", path: "/scans/new", icon: <ScanIcon /> },
  { label: "Hosts & Services", path: "/hosts", icon: <HostsIcon /> },
  { label: "Security Findings", path: "/findings", icon: <FindingsIcon /> },
  { label: "Reports", path: "/reports", icon: <ReportsIcon /> },
  { label: "Settings", path: "/settings", icon: <SettingsIcon /> },
];

interface SidebarProps {
  collapsed: boolean;
  mobileOpen: boolean;
  onToggleCollapse: () => void;
  onCloseMobile: () => void;
}

export function Sidebar({
  collapsed,
  mobileOpen,
  onToggleCollapse,
  onCloseMobile,
}: SidebarProps) {
  const location = useLocation();
  const navigate = useNavigate();

  const drawerWidth = collapsed
    ? COLLAPSED_DRAWER_WIDTH
    : EXPANDED_DRAWER_WIDTH;

  const isSelected = (path: string) => {
    if (path === "/") {
      return location.pathname === "/";
    }
    return location.pathname.startsWith(path);
  };

  const renderContent = (isMobile: boolean) => {
    const showLabels = isMobile || !collapsed;

    return (
      <Box
        sx={{
          height: "100%",
          display: "flex",
          flexDirection: "column",
          bgcolor: SIDEBAR_COLORS.background,
          color: SIDEBAR_COLORS.textPrimary,
        }}
      >
        <Box
          sx={{
            px: 2,
            py: 2,
            display: "flex",
            alignItems: "center",
            justifyContent: showLabels ? "space-between" : "center",
            minHeight: 64,
          }}
        >
          <Box sx={{ display: "flex", alignItems: "center", gap: 1.25 }}>
            <BrandIcon sx={{ color: "#38bdf8", fontSize: 28 }} />
            {showLabels ? (
              <Box>
                <Typography
                  variant="subtitle1"
                  sx={{ fontWeight: 700, lineHeight: 1.15, color: "#f8fafc" }}
                >
                  NetScope
                </Typography>
                <Typography
                  variant="caption"
                  sx={{ color: SIDEBAR_COLORS.textMuted, display: "block" }}
                >
                  Security Assessment
                </Typography>
              </Box>
            ) : null}
          </Box>
          {!isMobile ? (
            <IconButton
              size="small"
              onClick={onToggleCollapse}
              aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
              sx={{ color: SIDEBAR_COLORS.textMuted }}
            >
              {collapsed ? <ExpandIcon /> : <CollapseIcon />}
            </IconButton>
          ) : null}
        </Box>

        <Divider sx={{ borderColor: SIDEBAR_COLORS.border }} />

        <List sx={{ px: 1, py: 1.5, flexGrow: 1 }}>
          {NAV_ITEMS.map((item) => {
            const active = isSelected(item.path);
            const button = (
              <ListItemButton
                key={item.path}
                selected={active}
                onClick={() => {
                  navigate(item.path);
                  if (isMobile) {
                    onCloseMobile();
                  }
                }}
                sx={{
                  borderRadius: 2,
                  mb: 0.5,
                  justifyContent: showLabels ? "flex-start" : "center",
                  px: showLabels ? 1.5 : 1,
                  color: active ? "#ffffff" : SIDEBAR_COLORS.textMuted,
                  "&.Mui-selected": {
                    bgcolor: SIDEBAR_COLORS.activeItem,
                    color: "#ffffff",
                    "&:hover": {
                      bgcolor: SIDEBAR_COLORS.activeItem,
                    },
                  },
                  "&:hover": {
                    bgcolor: SIDEBAR_COLORS.surfaceHover,
                    color: "#ffffff",
                  },
                }}
              >
                <ListItemIcon
                  sx={{
                    minWidth: showLabels ? 36 : 0,
                    color: "inherit",
                    justifyContent: "center",
                  }}
                >
                  {item.icon}
                </ListItemIcon>
                {showLabels ? (
                  <ListItemText
                    primary={item.label}
                    primaryTypographyProps={{
                      fontSize: "0.9rem",
                      fontWeight: active ? 600 : 500,
                    }}
                  />
                ) : null}
              </ListItemButton>
            );

            return showLabels ? (
              button
            ) : (
              <Tooltip key={item.path} title={item.label} placement="right">
                {button}
              </Tooltip>
            );
          })}
        </List>

        {showLabels ? (
          <Box sx={{ p: 2, borderTop: `1px solid ${SIDEBAR_COLORS.border}` }}>
            <Typography
              variant="caption"
              sx={{ color: SIDEBAR_COLORS.textMuted, display: "block" }}
            >
              Local Workspace
            </Typography>
            <Typography variant="caption" sx={{ color: "#cbd5e1" }}>
              Authorized Assessment Only
            </Typography>
          </Box>
        ) : null}
      </Box>
    );
  };

  return (
    <>
      <Drawer
        variant="temporary"
        open={mobileOpen}
        onClose={onCloseMobile}
        ModalProps={{ keepMounted: true }}
        sx={{
          display: { xs: "block", md: "none" },
          "& .MuiDrawer-paper": {
            width: EXPANDED_DRAWER_WIDTH,
            borderRight: "none",
          },
        }}
      >
        {renderContent(true)}
      </Drawer>

      <Drawer
        variant="permanent"
        open
        sx={{
          display: { xs: "none", md: "block" },
          width: drawerWidth,
          flexShrink: 0,
          "& .MuiDrawer-paper": {
            width: drawerWidth,
            boxSizing: "border-box",
            borderRight: "none",
            transition: "width 180ms ease",
            overflowX: "hidden",
          },
        }}
      >
        {renderContent(false)}
      </Drawer>
    </>
  );
}
