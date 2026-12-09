import { requestJson } from "./apiClient";
import type { FindingsListResponse, ScanDetailResponse } from "../types/api";

export function fetchScanDetail(scanId: string): Promise<ScanDetailResponse> {
  return requestJson<ScanDetailResponse>(
    `/api/scans/${encodeURIComponent(scanId)}`
  );
}

export function fetchScanFindings(
  scanId: string
): Promise<FindingsListResponse> {
  return requestJson<FindingsListResponse>(
    `/api/scans/${encodeURIComponent(scanId)}/findings`
  );
}
