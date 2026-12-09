import { requestJson } from "./apiClient";
import type { ReportListResponse } from "../types/api";

export function fetchAllReports(): Promise<ReportListResponse> {
  return requestJson<ReportListResponse>("/api/reports");
}

export function fetchScanReports(scanId: string): Promise<ReportListResponse> {
  return requestJson<ReportListResponse>(
    `/api/scans/${encodeURIComponent(scanId)}/reports`
  );
}
