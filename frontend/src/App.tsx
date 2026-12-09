import { CssBaseline, ThemeProvider } from "@mui/material";
import { useMemo, useState } from "react";
import { BrowserRouter } from "react-router-dom";

import { useBackendHealth } from "./hooks/useBackendHealth";
import { AppRoutes } from "./routes/AppRoutes";
import { buildNetScopeTheme } from "./theme/theme";

const THEME_STORAGE_KEY = "netscope_theme_mode";

export function App() {
  const [themeMode, setThemeMode] = useState<"light" | "dark">(() => {
    try {
      const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
      return saved === "dark" ? "dark" : "light";
    } catch {
      return "light";
    }
  });

  const theme = useMemo(() => buildNetScopeTheme(themeMode), [themeMode]);
  const healthState = useBackendHealth();

  function handleChangeThemeMode(mode: "light" | "dark") {
    setThemeMode(mode);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, mode);
    } catch {
      // Ignore storage error
    }
  }

  return (
    <ThemeProvider theme={theme}>
      <CssBaseline />
      <BrowserRouter>
        <AppRoutes
          healthState={healthState}
          themeMode={themeMode}
          onChangeThemeMode={handleChangeThemeMode}
        />
      </BrowserRouter>
    </ThemeProvider>
  );
}

export default App;
