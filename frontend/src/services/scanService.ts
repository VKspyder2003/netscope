import { requestJson } from "./apiClient";
import type {
  CreateScanRequest,
  ScanAcceptedResponse,
  ScanListResponse,
  ScanStatusResponse,
} from "../types/api";

export function fetchScans(): Promise<ScanListResponse> {
  return requestJson<ScanListResponse>("/api/scans");
}

export function startScan(
  payload: CreateScanRequest
): Promise<ScanAcceptedResponse> {
  return requestJson<ScanAcceptedResponse>("/api/scans", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function fetchScanStatus(scanId: string): Promise<ScanStatusResponse> {
  return requestJson<ScanStatusResponse>(
    `/api/scans/${encodeURIComponent(scanId)}/status`
  );
}

export function importXmlScan(params: {
  file: File;
  analyze: boolean;
  reportFormat: "html" | "json" | null;
}): Promise<ScanAcceptedResponse> {
  const form = new FormData();
  form.append("file", params.file);
  form.append("analyze", String(params.analyze));
  if (params.reportFormat) {
    form.append("report_format", params.reportFormat);
  }

  return requestJson<ScanAcceptedResponse>("/api/scans/import-xml", {
    method: "POST",
    body: form,
  });
}
