import { Box } from "@mui/material";
import { useState, type ReactNode } from "react";

import type { BackendHealthState } from "../hooks/useBackendHealth";
import { Header } from "../components/layout/Header";
import { Sidebar } from "../components/layout/Sidebar";

interface AppLayoutProps {
  title: string;
  healthState: BackendHealthState;
  children: ReactNode;
}

export function AppLayout({ title, healthState, children }: AppLayoutProps) {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);

  return (
    <Box sx={{ display: "flex", minHeight: "100vh", bgcolor: "background.default" }}>
      <Sidebar
        collapsed={collapsed}
        mobileOpen={mobileOpen}
        onToggleCollapse={() => setCollapsed((prev) => !prev)}
        onCloseMobile={() => setMobileOpen(false)}
      />

      <Box
        sx={{
          flexGrow: 1,
          display: "flex",
          flexDirection: "column",
          minWidth: 0,
        }}
      >
        <Header
          title={title}
          healthState={healthState}
          onOpenMobileNav={() => setMobileOpen(true)}
        />

        <Box
          component="main"
          sx={{
            flexGrow: 1,
            p: { xs: 2, sm: 3 },
            maxWidth: 1400,
            width: "100%",
            mx: "auto",
          }}
        >
          {children}
        </Box>
      </Box>
    </Box>
  );
}
