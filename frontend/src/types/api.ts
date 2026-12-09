export type SeverityLevel =
  | "Critical"
  | "High"
  | "Medium"
  | "Low"
  | "Informational";

export type ScanLifecycleStatus = "queued" | "running" | "completed" | "failed";

export interface HealthResponse {
  status: string;
  app_name: string;
  version: string;
  nmap_available: boolean;
  nmap_path: string | null;
  reports_dir: string;
  reports_dir_available: boolean;
  default_ports: string;
  default_timeout_seconds: number;
  max_concurrent_scans: number;
  active_scans: number;
  persistence_mode: string;
}

export interface CreateScanRequest {
  target: string;
  scope: string;
  resolved_ip?: string | null;
  ports?: string | null;
  os_detection: boolean;
  analyze: boolean;
  report_format: "html" | "json" | null;
}

export interface ScanAcceptedResponse {
  scan_id: string;
  status: string;
  message: string;
  target: string;
  scope: string;
  selected_ip: string | null;
}

export interface ScanStatusResponse {
  scan_id: string;
  source_type: string;
  status: ScanLifecycleStatus;
  stage: string;
  target: string;
  scope: string | null;
  selected_ip: string | null;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  error: string | null;
}

export interface ScanListItem {
  scan_id: string;
  source_type: string;
  target: string;
  normalized_target: string | null;
  selected_ip: string | null;
  scope: string | null;
  status: ScanLifecycleStatus;
  stage: string;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  error: string | null;
  hosts_count: number;
  hosts_up: number;
  open_ports_count: number;
  filtered_ports_count: number;
  findings_count: number;
  severity_counts: Record<string, number>;
  report_count: number;
}

export interface ScanListResponse {
  scans: ScanListItem[];
  total: number;
}

export interface HostAddress {
  addr: string;
  addrtype: string;
  vendor: string | null;
}

export interface ServiceInfo {
  name: string;
  product: string | null;
  version: string | null;
  extrainfo: string | null;
  tunnel: string | null;
  method: string | null;
  conf: number | null;
}

export interface PortInfo {
  port: number;
  protocol: string;
  state: string;
  reason: string | null;
  service: ServiceInfo | null;
}

export interface OSMatchInfo {
  name: string;
  accuracy: number;
  line: string | null;
}

export interface HostInfo {
  primary_address: string;
  addresses: HostAddress[];
  status: string;
  status_reason: string | null;
  hostnames: string[];
  ports: PortInfo[];
  os_matches: OSMatchInfo[];
  open_ports_count: number;
  closed_ports_count: number;
  filtered_ports_count: number;
}

export interface ScanMetadata {
  scanner: string | null;
  nmap_version: string | null;
  args: string | null;
  start_time: string | null;
  end_time: string | null;
  elapsed_seconds: number | null;
  exit_status: string | null;
  summary: string | null;
}

export interface TargetMetadata {
  original_target: string;
  normalized_target: string;
  normalized_hostname: string | null;
  url_scheme: string | null;
  url_port: number | null;
  is_ip_literal: boolean;
  resolved_addresses: string[];
  selected_ip: string;
  scanned_ip: string;
  authorization_scope: string;
  authorization_scope_type: string;
}

export interface ScanSummary {
  total_hosts: number;
  hosts_up: number;
  hosts_down: number;
  total_ports: number;
  open_ports: number;
  closed_ports: number;
  filtered_ports: number;
}

export interface ScanDetailResponse {
  scan_id: string;
  source_type: string;
  status: string;
  stage: string;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  metadata: ScanMetadata;
  target_metadata: TargetMetadata | null;
  summary: ScanSummary;
  hosts: HostInfo[];
}

export interface AffectedPort {
  port: number;
  protocol: string;
}

export interface FindingItem {
  id: string;
  rule_id: string;
  title: string;
  description: string;
  severity: SeverityLevel;
  finding_type: string;
  category: string;
  affected_host: string;
  affected_ports: AffectedPort[];
  evidence: string[];
  confidence: string;
  recommendation: string;
  priority_group: string;
  potential_impact: string | null;
}

export interface FindingsSummary {
  total_hosts_analyzed: number;
  total_ports_analyzed: number;
  total_findings: number;
  counts_by_severity: Record<string, number>;
  counts_by_finding_type: Record<string, number>;
  overall_assessment: string;
}

export interface FindingsListResponse {
  scan_id: string;
  analyzed: boolean;
  summary: FindingsSummary | null;
  findings: FindingItem[];
}

export interface ReportItem {
  report_id: string;
  scan_id: string | null;
  target: string;
  timestamp_folder: string;
  filename: string;
  format: string;
  artifact_type: string;
  size_bytes: number;
  created_at: string;
  download_url: string;
  view_url: string | null;
}

export interface ReportListResponse {
  reports: ReportItem[];
  total: number;
}
