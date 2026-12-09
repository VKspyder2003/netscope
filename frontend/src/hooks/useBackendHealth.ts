import { useCallback, useEffect, useState } from "react";

import { fetchHealth } from "../services/healthService";
import type { HealthResponse } from "../types/api";

export interface BackendHealthState {
  health: HealthResponse | null;
  loading: boolean;
  error: string | null;
  refresh: () => void;
}

export function useBackendHealth(pollIntervalMs = 15000): BackendHealthState {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const data = await fetchHealth();
      setHealth(data);
      setError(null);
    } catch (err) {
      setHealth(null);
      setError(
        err instanceof Error ? err.message : "Unable to reach backend API"
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => {
      void load();
    }, pollIntervalMs);
    return () => window.clearInterval(timer);
  }, [load, pollIntervalMs]);

  return { health, loading, error, refresh: () => void load() };
}
