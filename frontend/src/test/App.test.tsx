import { ThemeProvider } from "@mui/material";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { BackendHealthState } from "../hooks/useBackendHealth";
import { AppRoutes } from "../routes/AppRoutes";
import { buildNetScopeTheme } from "../theme/theme";

const mockHealth: BackendHealthState = {
  health: {
    status: "ok",
    app_name: "NetScope API",
    version: "0.4.0",
    nmap_available: false,
    nmap_path: null,
    reports_dir: "reports_generated",
    reports_dir_available: true,
    default_ports: "22,80,443,8000",
    default_timeout_seconds: 120,
    max_concurrent_scans: 2,
    active_scans: 0,
    persistence_mode: "in_memory",
  },
  loading: false,
  error: null,
  refresh: vi.fn(),
};

function renderAt(
  initialPath = "/",
  healthState: BackendHealthState = mockHealth
) {
  const theme = buildNetScopeTheme("light");
  return render(
    <ThemeProvider theme={theme}>
      <MemoryRouter initialEntries={[initialPath]}>
        <AppRoutes
          healthState={healthState}
          themeMode="light"
          onChangeThemeMode={vi.fn()}
        />
      </MemoryRouter>
    </ThemeProvider>
  );
}

describe("NetScope Frontend", () => {
  beforeEach(() => {
    window.localStorage.clear();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders empty state on Dashboard when there are no scans", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/api/scans")) {
        return new Response(JSON.stringify({ scans: [], total: 0 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.endsWith("/api/reports")) {
        return new Response(JSON.stringify({ reports: [], total: 0 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    renderAt("/");

    expect(
      await screen.findByText(/No security assessments in this session yet/i)
    ).toBeInTheDocument();
    expect(screen.getByText(/Backend Online/i)).toBeInTheDocument();
  });

  it("validates scan form and polls scan status until completed", async () => {
    const user = userEvent.setup();
    let statusCalls = 0;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/api/scans") && init?.method === "POST") {
        return new Response(
          JSON.stringify({
            scan_id: "NS-20261209-001",
            status: "queued",
            message: "Scan accepted successfully",
            target: "127.0.0.1",
            scope: "127.0.0.1/32",
            selected_ip: "127.0.0.1",
          }),
          { status: 202, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith("/api/scans/NS-20261209-001/status")) {
        statusCalls += 1;
        const done = statusCalls >= 2;
        return new Response(
          JSON.stringify({
            scan_id: "NS-20261209-001",
            source_type: "live_scan",
            status: done ? "completed" : "running",
            stage: done ? "completed" : "nmap_scanning",
            target: "127.0.0.1",
            scope: "127.0.0.1/32",
            selected_ip: "127.0.0.1",
            created_at: "2026-12-09T14:00:00+05:30",
            started_at: "2026-12-09T14:00:01+05:30",
            completed_at: done ? "2026-12-09T14:00:04+05:30" : null,
            error: null,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response("{}", { status: 404 });
    });

    renderAt("/scans/new");

    // Client-side validation for missing target
    await user.click(screen.getByRole("button", { name: /Start Scan/i }));
    expect(
      await screen.findByText(/Target IP address, hostname, or URL is required/i)
    ).toBeInTheDocument();

    await user.type(
      screen.getByLabelText(/Target \(IP, Hostname, or HTTP\/HTTPS URL\)/i),
      "127.0.0.1"
    );
    await user.type(
      screen.getByLabelText(/Authorized Scope/i),
      "127.0.0.1/32"
    );

    await user.click(screen.getByRole("button", { name: /Start Scan/i }));
    expect(await screen.findByText("NS-20261209-001")).toBeInTheDocument();

    await waitFor(
      () => {
        expect(screen.getByText("Completed")).toBeInTheDocument();
      },
      { timeout: 4000 }
    );
  });

  it("renders findings with severity and search filtering", async () => {
    const user = userEvent.setup();

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/api/scans")) {
        return new Response(
          JSON.stringify({
            scans: [
              {
                scan_id: "NS-20261209-002",
                source_type: "xml_import",
                target: "sample-scan",
                normalized_target: "sample-scan",
                selected_ip: null,
                scope: null,
                status: "completed",
                stage: "completed",
                created_at: "2026-12-09T14:10:00+05:30",
                started_at: "2026-12-09T14:10:00+05:30",
                completed_at: "2026-12-09T14:10:00+05:30",
                error: null,
                hosts_count: 1,
                hosts_up: 1,
                open_ports_count: 2,
                filtered_ports_count: 0,
                findings_count: 2,
                severity_counts: { Low: 1, Informational: 1 },
                report_count: 3,
              },
            ],
            total: 1,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith("/api/scans/NS-20261209-002/findings")) {
        return new Response(
          JSON.stringify({
            scan_id: "NS-20261209-002",
            analyzed: true,
            summary: {
              total_hosts_analyzed: 1,
              total_ports_analyzed: 2,
              total_findings: 2,
              counts_by_severity: { Low: 1, Informational: 1 },
              counts_by_finding_type: { Risk: 1, Observation: 1 },
              overall_assessment: "Identified 1 risk and 1 observation.",
            },
            findings: [
              {
                id: "F-1",
                rule_id: "NETSCOPE-HTTP-001",
                title: "Unencrypted HTTP service reachable",
                description: "HTTP does not encrypt traffic.",
                severity: "Low",
                finding_type: "Risk",
                category: "Unencrypted Web Services",
                affected_host: "192.168.10.10",
                affected_ports: [{ port: 80, protocol: "tcp" }],
                evidence: ["Host: 192.168.10.10", "Port: 80/tcp"],
                confidence: "High",
                recommendation: "Use HTTPS.",
                priority_group: "Planned remediation",
                potential_impact: "Plaintext traffic.",
              },
              {
                id: "F-2",
                rule_id: "NETSCOPE-REMOTE-ADMIN-001",
                title: "SSH remote administration service reachable",
                description: "SSH open on 22/tcp.",
                severity: "Informational",
                finding_type: "Observation",
                category: "Remote Administration Services",
                affected_host: "192.168.10.10",
                affected_ports: [{ port: 22, protocol: "tcp" }],
                evidence: ["Host: 192.168.10.10", "Port: 22/tcp"],
                confidence: "High",
                recommendation: "Restrict SSH access.",
                priority_group: "Informational review",
                potential_impact: null,
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response("{}", { status: 404 });
    });

    renderAt("/findings");

    expect(
      await screen.findByText("Unencrypted HTTP service reachable")
    ).toBeInTheDocument();
    expect(
      screen.getByText("SSH remote administration service reachable")
    ).toBeInTheDocument();

    await user.type(screen.getByLabelText(/Search title or rule ID/i), "HTTP");
    expect(
      screen.getByText("Unencrypted HTTP service reachable")
    ).toBeInTheDocument();
    expect(
      screen.queryByText("SSH remote administration service reachable")
    ).not.toBeInTheDocument();
  });

  it("renders reports list with open and download links", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      if (String(input).endsWith("/api/reports")) {
        return new Response(
          JSON.stringify({
            reports: [
              {
                report_id: "RPT-0123456789abcdef",
                scan_id: "NS-20261209-001",
                target: "sample-scan",
                timestamp_folder: "20261209_140000_IST",
                filename: "security-report.html",
                format: "html",
                artifact_type: "security_report",
                size_bytes: 24576,
                created_at: "2026-12-09T14:00:00+05:30",
                download_url: "/api/reports/RPT-0123456789abcdef/download",
                view_url: "/api/reports/RPT-0123456789abcdef/download?inline=true",
              },
            ],
            total: 1,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response("{}", { status: 404 });
    });

    renderAt("/reports");

    expect(await screen.findByText("security-report.html")).toBeInTheDocument();
    const openLink = screen.getByRole("link", { name: /Open HTML/i });
    const downloadLink = screen.getByRole("link", { name: /Download/i });
    expect(openLink).toHaveAttribute(
      "href",
      "/api/reports/RPT-0123456789abcdef/download?inline=true"
    );
    expect(downloadLink).toHaveAttribute(
      "href",
      "/api/reports/RPT-0123456789abcdef/download"
    );
  });

  it("displays Backend Offline status when health check fails", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("Network error"));

    const offlineHealth: BackendHealthState = {
      health: null,
      loading: false,
      error: "Network error",
      refresh: vi.fn(),
    };
    renderAt("/settings", offlineHealth);

    expect(screen.getByText("Backend Offline")).toBeInTheDocument();
    expect(screen.getByText(/Backend unreachable/i)).toBeInTheDocument();
  });
});
