import { Navigate, Route, Routes, useLocation } from "react-router-dom";

import type { BackendHealthState } from "../hooks/useBackendHealth";
import { AppLayout } from "../layouts/AppLayout";
import { DashboardPage } from "../pages/Dashboard/DashboardPage";
import { FindingsPage } from "../pages/Findings/FindingsPage";
import { HostsPage } from "../pages/Hosts/HostsPage";
import { NewScanPage } from "../pages/NewScan/NewScanPage";
import { ReportsPage } from "../pages/Reports/ReportsPage";
import { SettingsPage } from "../pages/Settings/SettingsPage";

const ROUTE_TITLES: Record<string, string> = {
  "/": "Dashboard",
  "/scans/new": "New Scan",
  "/hosts": "Hosts & Services",
  "/findings": "Security Findings",
  "/reports": "Reports",
  "/settings": "Settings",
};

interface AppRoutesProps {
  healthState: BackendHealthState;
  themeMode: "light" | "dark";
  onChangeThemeMode: (mode: "light" | "dark") => void;
}

export function AppRoutes({
  healthState,
  themeMode,
  onChangeThemeMode,
}: AppRoutesProps) {
  const location = useLocation();
  const title = ROUTE_TITLES[location.pathname] ?? "NetScope";

  return (
    <AppLayout title={title} healthState={healthState}>
      <Routes>
        <Route path="/" element={<DashboardPage />} />
        <Route
          path="/scans/new"
          element={
            <NewScanPage defaultPorts={healthState.health?.default_ports} />
          }
        />
        <Route path="/hosts" element={<HostsPage />} />
        <Route path="/findings" element={<FindingsPage />} />
        <Route path="/reports" element={<ReportsPage />} />
        <Route
          path="/settings"
          element={
            <SettingsPage
              healthState={healthState}
              themeMode={themeMode}
              onChangeThemeMode={onChangeThemeMode}
            />
          }
        />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </AppLayout>
  );
}
