import { requestJson } from "./apiClient";
import type { HealthResponse } from "../types/api";

export function fetchHealth(): Promise<HealthResponse> {
  return requestJson<HealthResponse>("/api/health");
}
