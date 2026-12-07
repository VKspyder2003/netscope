from __future__ import annotations

import html
from pathlib import Path
from typing import Any

from analysis.models import FindingType
from analysis.severity import SEVERITY_ORDER, Severity
from reporting.models import HostSummary, ReportFinding, SecurityReport
from reporting.paths import resolve_output_path
from reporting.prioritization import PRIORITY_GROUP_ORDER, PriorityGroup

_SEVERITY_CSS_CLASS: dict[str, str] = {
    Severity.CRITICAL.value: "sev-critical",
    Severity.HIGH.value: "sev-high",
    Severity.MEDIUM.value: "sev-medium",
    Severity.LOW.value: "sev-low",
    Severity.INFORMATIONAL.value: "sev-info",
}

_STYLESHEET = """
:root {
  --bg: #f4f6f9;
  --surface: #ffffff;
  --surface-muted: #f8fafc;
  --border: #d8e0ea;
  --text: #182230;
  --text-muted: #4b5c72;
  --accent: #1d4ed8;
  --accent-soft: #eff6ff;
  --sev-critical-bg: #7f1d1d;
  --sev-critical-fg: #ffffff;
  --sev-high-bg: #b91c1c;
  --sev-high-fg: #ffffff;
  --sev-medium-bg: #b45309;
  --sev-medium-fg: #ffffff;
  --sev-low-bg: #1d4ed8;
  --sev-low-fg: #ffffff;
  --sev-info-bg: #475569;
  --sev-info-fg: #ffffff;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.55;
}
.container {
  max-width: 1140px;
  margin: 0 auto;
  padding: 24px 16px 48px;
}
.report-header {
  background: #0f172a;
  color: #f8fafc;
  border-radius: 10px;
  padding: 24px 28px;
  margin-bottom: 20px;
}
.brand {
  font-size: 0.85rem;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: #93c5fd;
  font-weight: 700;
}
.report-header h1 {
  margin: 6px 0 12px;
  font-size: 1.75rem;
  line-height: 1.25;
}
.meta-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 10px 18px;
  font-size: 0.9rem;
  color: #cbd5e1;
}
.meta-grid strong { color: #ffffff; }
.section {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 20px 24px;
  margin-bottom: 20px;
}
.section h2 {
  margin: 0 0 14px;
  font-size: 1.25rem;
  border-bottom: 1px solid var(--border);
  padding-bottom: 8px;
  color: #0f172a;
}
.section h3 {
  margin: 16px 0 8px;
  font-size: 1.02rem;
  color: #1e293b;
}
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px;
  margin-bottom: 16px;
}
.kpi-card {
  background: var(--surface-muted);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 14px 16px;
}
.kpi-label {
  font-size: 0.8rem;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--text-muted);
}
.kpi-value {
  font-size: 1.6rem;
  font-weight: 700;
  margin-top: 4px;
}
.severity-row {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
}
.sev-pill {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 6px 12px;
  border-radius: 999px;
  font-size: 0.85rem;
  font-weight: 600;
}
.badge {
  display: inline-block;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 0.78rem;
  font-weight: 700;
  letter-spacing: 0.02em;
}
.badge-muted {
  background: #e2e8f0;
  color: #1e293b;
}
.badge-accent {
  background: var(--accent-soft);
  color: var(--accent);
  border: 1px solid #bfdbfe;
}
.sev-critical { background: var(--sev-critical-bg); color: var(--sev-critical-fg); }
.sev-high { background: var(--sev-high-bg); color: var(--sev-high-fg); }
.sev-medium { background: var(--sev-medium-bg); color: var(--sev-medium-fg); }
.sev-low { background: var(--sev-low-bg); color: var(--sev-low-fg); }
.sev-info { background: var(--sev-info-bg); color: var(--sev-info-fg); }
.callout {
  background: var(--surface-muted);
  border-left: 4px solid var(--accent);
  padding: 12px 16px;
  border-radius: 4px;
  margin: 12px 0;
}
.table-wrap {
  overflow-x: auto;
}
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.9rem;
}
th, td {
  text-align: left;
  padding: 10px 12px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th {
  background: var(--surface-muted);
  font-weight: 600;
  color: #0f172a;
}
.finding-card {
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 16px 18px;
  margin-bottom: 14px;
  background: var(--surface);
}
.finding-header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 10px;
}
.finding-title {
  font-size: 1.05rem;
  font-weight: 700;
  margin: 0;
}
.badges {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.finding-meta {
  font-size: 0.86rem;
  color: var(--text-muted);
  margin-bottom: 10px;
}
.evidence-list, .plain-list {
  margin: 6px 0 10px;
  padding-left: 20px;
}
code {
  font-family: Consolas, "Courier New", monospace;
  font-size: 0.86em;
  background: #f1f5f9;
  padding: 1px 5px;
  border-radius: 4px;
}
.report-footer {
  text-align: center;
  color: var(--text-muted);
  font-size: 0.85rem;
  margin-top: 24px;
}
@media print {
  body { background: #ffffff; }
  .container { max-width: 100%; padding: 0; }
  .section, .finding-card, .report-header { break-inside: avoid; }
  .report-header { background: #1e293b !important; color: #ffffff !important; }
}
""".strip()


def _esc(value: Any) -> str:
    """Safely HTML-escape any dynamic value including quotes."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _severity_badge(severity_label: str) -> str:
    """Render an escaped severity badge span."""
    css_class = _SEVERITY_CSS_CLASS.get(severity_label, "sev-info")
    return f'<span class="badge {css_class}">{_esc(severity_label)}</span>'


def _render_overview_section(report: SecurityReport) -> str:
    meta = report.report_metadata
    scan = report.scan_metadata
    scope_display = meta.assessment_scope or "Not explicitly specified"
    target_meta = scan.get("target_metadata")
    target_meta_html = ""
    if isinstance(target_meta, dict):
        orig_target = target_meta.get("original_target") or "N/A"
        norm_host = target_meta.get("normalized_hostname") or "N/A (IP literal)"
        resolved_list = target_meta.get("resolved_addresses") or []
        resolved_str = ", ".join(str(addr) for addr in resolved_list) or "N/A"
        scanned_ip = target_meta.get("scanned_ip") or "N/A"
        scope_type = target_meta.get("authorization_scope_type") or "N/A"
        target_meta_html = (
            '<div class="meta-grid" style="margin-top:10px;padding-top:10px;'
            'border-top:1px solid #334155;">'
            f"<div><strong>User Target:</strong> {_esc(orig_target)}</div>"
            f"<div><strong>Target Hostname:</strong> {_esc(norm_host)}</div>"
            f"<div><strong>Resolved IPs:</strong> {_esc(resolved_str)}</div>"
            f"<div><strong>Scanned IP:</strong> {_esc(scanned_ip)}</div>"
            f"<div><strong>Auth Scope Type:</strong> {_esc(scope_type)}</div>"
            "</div>"
        )
    return f"""
<header class="report-header">
  <div class="brand">{_esc(meta.application_name)} Security Reporting</div>
  <h1>{_esc(meta.report_title)}</h1>
  <div class="meta-grid">
    <div><strong>Report ID:</strong> {_esc(meta.report_id)}</div>
    <div><strong>Generated:</strong> {_esc(meta.generated_at)}</div>
    <div><strong>App Version:</strong> {_esc(meta.application_version)}</div>
    <div><strong>Scope:</strong> {_esc(scope_display)}</div>
    <div><strong>Scanner:</strong> {_esc(scan.get('scanner') or 'N/A')} {_esc(scan.get('nmap_version') or '')}</div>
    <div><strong>Scan Window:</strong> {_esc(scan.get('start_time') or 'N/A')} &rarr; {_esc(scan.get('end_time') or 'N/A')}</div>
  </div>
  {target_meta_html}
  <div style="margin-top:10px;font-size:0.85rem;color:#cbd5e1;">
    <strong>Scan Arguments:</strong> <code>{_esc(scan.get('args') or 'N/A')}</code>
  </div>
</header>
""".strip()


def _render_executive_dashboard(report: SecurityReport) -> str:
    exec_sum = report.executive_summary
    sev_pills = []
    for sev in SEVERITY_ORDER:
        count = exec_sum.severity_distribution.get(sev.value, 0)
        css_class = _SEVERITY_CSS_CLASS[sev.value]
        sev_pills.append(
            f'<div class="sev-pill {css_class}"><span>{_esc(sev.value)}</span>'
            f'<span>{count}</span></div>'
        )

    return f"""
<section class="section" id="executive-dashboard">
  <h2>Executive Dashboard</h2>
  <div class="kpi-grid">
    <div class="kpi-card">
      <div class="kpi-label">Hosts Assessed</div>
      <div class="kpi-value">{exec_sum.total_hosts_identified}</div>
      <div style="font-size:0.82rem;color:#4b5c72;">{exec_sum.hosts_up} up / {exec_sum.hosts_down} down</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Ports Analyzed</div>
      <div class="kpi-value">{exec_sum.total_ports_analyzed}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Total Findings</div>
      <div class="kpi-value">{exec_sum.total_findings}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Visibility Status</div>
      <div class="kpi-value" style="font-size:1.25rem;">{_esc(report.coverage_assessment.visibility_status)}</div>
    </div>
  </div>
  <h3>Severity Distribution</h3>
  <div class="severity-row">
    {''.join(sev_pills)}
  </div>
</section>
""".strip()


def _render_overall_assessment(report: SecurityReport) -> str:
    exec_sum = report.executive_summary
    key_items_html = ""
    if exec_sum.key_observations_and_risks:
        items = "".join(f"<li>{_esc(item)}</li>" for item in exec_sum.key_observations_and_risks)
        key_items_html = f'<h3>Key Observations and Risks</h3><ul class="plain-list">{items}</ul>'

    return f"""
<section class="section" id="overall-assessment">
  <h2>Overall Assessment</h2>
  <div class="callout">{_esc(exec_sum.overview)}</div>
  <p><strong>Technical Assessment:</strong> {_esc(report.overall_assessment.get('narrative', ''))}</p>
  <p><strong>Visibility Summary:</strong> {_esc(exec_sum.visibility_limitations_summary)}</p>
  {key_items_html}
</section>
""".strip()


def _render_risk_prioritization(report: SecurityReport) -> str:
    priority_counts = report.priority_summary.get("counts_by_priority_group", {})
    group_defs = report.priority_summary.get("group_definitions", {})

    rows: list[str] = []
    for group in PRIORITY_GROUP_ORDER:
        count = priority_counts.get(group.value, 0)
        desc = group_defs.get(group.value, "")
        rows.append(
            f"<tr><td><strong>{_esc(group.value)}</strong></td>"
            f"<td>{count}</td>"
            f"<td>{_esc(desc)}</td></tr>"
        )

    ordered_list_html = ""
    if report.prioritized_findings:
        ordered_rows = []
        for idx, finding in enumerate(report.prioritized_findings, start=1):
            ports_str = (
                ", ".join(p.format_short() for p in finding.affected_ports)
                if finding.affected_ports
                else "host-level"
            )
            hosts_str = ", ".join(finding.affected_hosts)
            ordered_rows.append(
                "<tr>"
                f"<td>{idx}</td>"
                f"<td>{_severity_badge(finding.severity.value)}</td>"
                f"<td>{_esc(finding.priority_group.value)}</td>"
                f"<td>{_esc(finding.confidence.value)}</td>"
                f"<td>{_esc(finding.finding_type.value)}</td>"
                f"<td><strong>{_esc(finding.title)}</strong><br><code>{_esc(finding.finding_id)}</code></td>"
                f"<td>{_esc(hosts_str)} ({_esc(ports_str)})</td>"
                "</tr>"
            )
        ordered_list_html = (
            "<h3>Prioritized Findings Queue</h3>"
            '<div class="table-wrap"><table><thead><tr>'
            "<th>#</th><th>Severity</th><th>Priority Group</th><th>Confidence</th>"
            "<th>Type</th><th>Finding</th><th>Affected Assets</th>"
            "</tr></thead><tbody>"
            + "".join(ordered_rows)
            + "</tbody></table></div>"
        )
    else:
        ordered_list_html = "<p>No findings require prioritization in this scan.</p>"

    return f"""
<section class="section" id="risk-prioritization">
  <h2>Risk Prioritization</h2>
  <div class="table-wrap">
    <table>
      <thead>
        <tr><th>Priority Group</th><th>Finding Count</th><th>Criteria</th></tr>
      </thead>
      <tbody>
        {''.join(rows)}
      </tbody>
    </table>
  </div>
  {ordered_list_html}
</section>
""".strip()


def _render_host_row(host: HostSummary) -> str:
    addrs = ", ".join(
        f"{addr.get('addr')} ({addr.get('addrtype')})"
        + (f" [{addr.get('vendor')}]" if addr.get("vendor") else "")
        for addr in host.addresses
    ) or host.primary_address
    hostnames = ", ".join(host.hostnames) if host.hostnames else "—"
    os_text = host.operating_system or "Not identified"
    services = (
        "<br>".join(_esc(svc) for svc in host.services_identified)
        if host.services_identified
        else "—"
    )
    highest_html = (
        _severity_badge(host.highest_severity) if host.highest_severity else "None"
    )
    return (
        "<tr>"
        f"<td><strong>{_esc(host.primary_address)}</strong><br>"
        f"<span style='font-size:0.82rem;color:#4b5c72;'>{_esc(addrs)}</span></td>"
        f"<td>{_esc(hostnames)}</td>"
        f"<td>{_esc(host.status)}</td>"
        f"<td>{_esc(os_text)}</td>"
        f"<td>Open: {host.open_ports_count}<br>Closed: {host.closed_ports_count}<br>"
        f"Filtered: {host.filtered_ports_count}</td>"
        f"<td>{services}</td>"
        f"<td>{host.finding_count}</td>"
        f"<td>{highest_html}</td>"
        "</tr>"
    )


def _render_host_inventory(report: SecurityReport) -> str:
    if not report.host_summaries:
        body = "<p>No hosts were recorded in this scan.</p>"
    else:
        rows = "".join(_render_host_row(host) for host in report.host_summaries)
        body = (
            '<div class="table-wrap"><table><thead><tr>'
            "<th>Addresses</th><th>Hostnames</th><th>Status</th><th>Operating System</th>"
            "<th>Ports</th><th>Identified Services</th><th>Findings</th><th>Highest Severity</th>"
            "</tr></thead><tbody>"
            f"{rows}"
            "</tbody></table></div>"
        )
    return f"""
<section class="section" id="host-inventory">
  <h2>Host Inventory</h2>
  {body}
</section>
""".strip()


def _render_finding_card(finding: ReportFinding) -> str:
    ports_str = (
        ", ".join(p.format_short() for p in finding.affected_ports)
        if finding.affected_ports
        else "Host-level"
    )
    hosts_str = ", ".join(finding.affected_hosts)
    evidence_items = "".join(f"<li><code>{_esc(item)}</code></li>" for item in finding.evidence)
    impact_html = (
        f"<p><strong>Potential Impact:</strong> {_esc(finding.potential_impact)}</p>"
        if finding.potential_impact
        else ""
    )
    multi_host_html = (
        f'<span class="badge badge-accent">Shared across {len(finding.shared_rule_hosts)} hosts</span>'
        if finding.is_multi_host
        else ""
    )

    return f"""
<article class="finding-card">
  <div class="finding-header">
    <h3 class="finding-title">{_esc(finding.title)}</h3>
    <div class="badges">
      {_severity_badge(finding.severity.value)}
      <span class="badge badge-muted">{_esc(finding.priority_group.value)}</span>
      <span class="badge badge-muted">Confidence: {_esc(finding.confidence.value)}</span>
      <span class="badge badge-muted">{_esc(finding.finding_type.value)}</span>
      {multi_host_html}
    </div>
  </div>
  <div class="finding-meta">
    <strong>ID:</strong> <code>{_esc(finding.finding_id)}</code> |
    <strong>Rule:</strong> <code>{_esc(finding.rule_id)}</code> |
    <strong>Category:</strong> {_esc(finding.category)} |
    <strong>Affected Hosts:</strong> {_esc(hosts_str)} |
    <strong>Affected Ports:</strong> {_esc(ports_str)}
  </div>
  <p><strong>Description:</strong> {_esc(finding.description)}</p>
  <p><strong>Technical Explanation:</strong> {_esc(finding.technical_explanation)}</p>
  {impact_html}
  <div><strong>Supporting Evidence:</strong></div>
  <ul class="evidence-list">{evidence_items}</ul>
  <p><strong>Recommended Remediation:</strong> {_esc(finding.recommendation)}</p>
</article>
""".strip()


def _render_detailed_findings(report: SecurityReport) -> str:
    if not report.prioritized_findings:
        content = "<p>No findings were generated for this scan.</p>"
    else:
        content = "\n".join(
            _render_finding_card(finding) for finding in report.prioritized_findings
        )
    return f"""
<section class="section" id="detailed-findings">
  <h2>Detailed Findings</h2>
  {content}
</section>
""".strip()


def _render_coverage_limitations(report: SecurityReport) -> str:
    cov = report.coverage_assessment
    limitation_items = "".join(f"<li>{_esc(item)}</li>" for item in report.limitations)
    return f"""
<section class="section" id="coverage-limitations">
  <h2>Coverage &amp; Visibility Limitations</h2>
  <div class="kpi-grid">
    <div class="kpi-card">
      <div class="kpi-label">Filtered Ports</div>
      <div class="kpi-value">{cov.filtered_ports_total}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Unidentified Open Services</div>
      <div class="kpi-value">{cov.unidentified_open_services_count}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Missing Service Versions</div>
      <div class="kpi-value">{cov.missing_version_count}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Unreachable Hosts</div>
      <div class="kpi-value">{len(cov.unreachable_hosts)}</div>
    </div>
  </div>
  <ul class="plain-list">{limitation_items}</ul>
</section>
""".strip()


def _render_recommendations(report: SecurityReport) -> str:
    actions: list[str] = []
    seen: set[tuple[str, str]] = set()
    for finding in report.prioritized_findings:
        if not finding.recommendation:
            continue
        key = (finding.priority_group.value, finding.recommendation)
        if key in seen:
            continue
        seen.add(key)
        hosts_str = ", ".join(finding.shared_rule_hosts or finding.affected_hosts)
        actions.append(
            f"<li><strong>[{_esc(finding.priority_group.value)} | {_esc(finding.severity.value)}]</strong> "
            f"{_esc(finding.recommendation)} "
            f"<span style='color:#4b5c72;'>(Applies to: {_esc(hosts_str)})</span></li>"
        )

    if not actions:
        actions = [
            f"<li>{_esc(item)}</li>"
            for item in report.executive_summary.recommended_next_actions
        ]

    return f"""
<section class="section" id="recommendations">
  <h2>Recommendations</h2>
  <ol class="plain-list">
    {''.join(actions)}
  </ol>
</section>
""".strip()


def render_html_report(report: SecurityReport) -> str:
    """Render a self-contained, escaped HTML5 security assessment report."""
    title = _esc(report.report_metadata.report_title)
    sections = "\n".join(
        [
            _render_overview_section(report),
            _render_executive_dashboard(report),
            _render_overall_assessment(report),
            _render_risk_prioritization(report),
            _render_host_inventory(report),
            _render_detailed_findings(report),
            _render_coverage_limitations(report),
            _render_recommendations(report),
        ]
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <style>
{_STYLESHEET}
  </style>
</head>
<body>
  <main class="container">
    {sections}
    <footer class="report-footer">
      Generated by {_esc(report.report_metadata.application_name)} v{_esc(report.report_metadata.application_version)}
      &bull; Report ID {_esc(report.report_metadata.report_id)}
    </footer>
  </main>
</body>
</html>
"""


def export_html_report(
    report: SecurityReport,
    output_path: str | Path,
    *,
    run_dir: str | Path | None = None,
) -> Path:
    """Write a standalone HTML SecurityReport document to disk."""
    destination = resolve_output_path(output_path, run_dir=run_dir)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(render_html_report(report), encoding="utf-8")
    return destination
