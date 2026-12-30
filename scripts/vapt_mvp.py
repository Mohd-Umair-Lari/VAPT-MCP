#!/usr/bin/env python3
from __future__ import annotations
import argparse, ipaddress, json, socket, sys, urllib.error, urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scope import assert_config_authorized
from tool_log import ToolRunLog

# Auto-generate professional PDF reports
try:
    import pdf_report
    PDF_AVAILABLE = True
except ImportError:
    PDF_AVAILABLE = False

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = PROJECT_ROOT / "config.json"
DEFAULT_REPORT_DIR = PROJECT_ROOT / "reports"
SAFE_RECON_PATHS = ["/robots.txt", "/sitemap.xml", "/.well-known/security.txt"]
REQUIRED_HEADERS = {
    "content-security-policy": ("Missing Content-Security-Policy header", "medium"),
    "x-frame-options": ("Missing X-Frame-Options header", "low"),
    "x-content-type-options": ("Missing X-Content-Type-Options header", "low"),
}

@dataclass
class Evidence:
    kind: str
    value: Any

@dataclass
class Finding:
    finding_id: str
    title: str
    severity: str
    description: str
    evidence: list[Evidence] = field(default_factory=list)
    confidence: str = "high"
    remediation: str = "Review this behavior and apply the recommended security configuration for the application."

@dataclass
class Assessment:
    assessment_id: str
    started_at_utc: str
    completed_at_utc: str | None
    target: dict[str, Any]
    status: str
    checks: list[str] = field(default_factory=list)
    observations: dict[str, Any] = field(default_factory=dict)
    recon: list[dict[str, Any]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

def load_config(path: Path) -> dict[str, Any]:
    config = json.loads(path.read_text(encoding="utf-8"))
    target = config.get("target", {})
    if not {"scheme", "host", "port", "base_path"}.issubset(target):
        raise ValueError("config target must include scheme, host, port, and base_path")
    assert_config_authorized(target)
    return config

def config_for_passive_url(url: str, allow_private: bool = False) -> dict[str, Any]:
    from urllib.parse import urlparse
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("passive URL must be an HTTP(S) URL without embedded credentials")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError("passive URL must contain only scheme, host, optional port, and root path")
    try:
        addresses = {item[4][0] for item in socket.getaddrinfo(parsed.hostname, parsed.port, type=socket.SOCK_STREAM)}
    except OSError as error:
        raise ValueError(f"passive URL host could not be resolved: {error}") from error
    if not allow_private:
        if any(not ipaddress.ip_address(address).is_global for address in addresses):
            raise ValueError("passive URL must resolve only to public internet addresses (use allow_private=True for internal targets)")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return {"target": {"scheme": parsed.scheme, "host": parsed.hostname, "port": port, "base_path": "/"},
            "timeout_seconds": 10, "user_agent": "VAPT-MVP-Passive/0.3"}

def target_url(target: dict[str, Any]) -> str:
    path = str(target.get("base_path", "/")); path = path if path.startswith("/") else "/" + path
    return f"{target['scheme']}://{target['host']}:{int(target['port'])}{path}"

def assess_headers(headers: dict[str, str]) -> list[Finding]:
    normalized = {k.lower(): v for k, v in headers.items()}; findings = []
    for header, (title, severity) in REQUIRED_HEADERS.items():
        if not normalized.get(header):
            findings.append(Finding(f"missing-{header.replace('-', '_')}", title, severity,
                f"The response did not include the recommended {header} response header.",
                [Evidence("response_header", {"header": header, "present": False})]))
    return findings

def assess_phase3(headers: dict[str, str], recon: list[dict[str, Any]]) -> list[Finding]:
    findings: list[Finding] = []
    if headers.get("Access-Control-Allow-Origin", "").strip() == "*":
        findings.append(Finding(
            "wildcard-cors", "Wildcard CORS policy", "low",
            "The response allows cross-origin requests from any origin. Confirm this is intended for the application.",
            [Evidence("response_header", {"header": "Access-Control-Allow-Origin", "value": "*"})],
        ))
    if headers.get("X-Recruiting"):
        findings.append(Finding(
            "recruiting-header-disclosure", "Recruiting path disclosed in response header", "info",
            "The response exposes an application route through the X-Recruiting header. This is usually low risk but should be intentional.",
            [Evidence("response_header", {"header": "X-Recruiting", "value": headers["X-Recruiting"]})],
        ))
    for item in recon:
        if item.get("status") == 200 and item.get("path") == "/sitemap.xml" and "html" in (item.get("content_type") or "").lower():
            findings.append(Finding(
                "sitemap-fallback", "Sitemap path returns HTML", "info",
                "The sitemap path returned HTML rather than an XML content type; it may be the application shell fallback, not a real sitemap.",
                [Evidence("recon_response", item)],
            ))
    return findings

def assess_phase4(headers: dict[str, str], final_url: str, requested_url: str) -> list[Finding]:
    findings: list[Finding] = []
    cookie = headers.get("Set-Cookie", "")
    if cookie and "secure" not in cookie.lower():
        findings.append(Finding("cookie-without-secure", "Cookie missing Secure attribute", "low",
            "A cookie was set without the Secure attribute.", [Evidence("set_cookie", cookie)],
            remediation="Set Secure on cookies when the application is served over HTTPS."))
    if cookie and "httponly" not in cookie.lower():
        findings.append(Finding("cookie-without-httponly", "Cookie missing HttpOnly attribute", "low",
            "A cookie was set without the HttpOnly attribute.", [Evidence("set_cookie", cookie)],
            remediation="Set HttpOnly on cookies that do not need browser JavaScript access."))
    if cookie and "samesite" not in cookie.lower():
        findings.append(Finding("cookie-without-samesite", "Cookie missing SameSite attribute", "low",
            "A cookie was set without a SameSite attribute.", [Evidence("set_cookie", cookie)],
            remediation="Set an appropriate SameSite policy, usually Lax or Strict."))
    if final_url != requested_url:
        findings.append(Finding("unexpected-redirect", "Request redirected", "info",
            "The target redirected the assessment request to another URL; confirm this is expected.",
            [Evidence("redirect", {"requested": requested_url, "final": final_url})]))
    allow = headers.get("Allow")
    if allow:
        findings.append(Finding("advertised-http-methods", "HTTP methods advertised", "info",
            "The response advertises supported HTTP methods. Review the list for methods not required by the application.",
            [Evidence("allow_header", allow)]))
    return findings

def finish_summary(assessment: Assessment) -> None:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in assessment.findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    assessment.summary = {"finding_count": len(assessment.findings), "by_severity": counts,
        "recon_paths_checked": len(assessment.recon), "error_count": len(assessment.errors)}

def safe_recon(target: dict[str, Any], user_agent: str, timeout: float,
               tool_log: ToolRunLog | None = None) -> list[dict[str, Any]]:
    base = f"{target['scheme']}://{target['host']}:{int(target['port'])}"; results = []
    for path in SAFE_RECON_PATHS:
        item: dict[str, Any] = {"path": path}; request = urllib.request.Request(base + path, headers={"User-Agent": user_agent})
        if tool_log:
            tool_log.record("safe_recon", "started", path=path)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                item.update(status=response.status, content_type=response.headers.get("Content-Type"))
            if tool_log:
                tool_log.record("safe_recon", "completed", path=path, status_code=item["status"])
        except urllib.error.HTTPError as error:
            item.update(status=error.code, content_type=error.headers.get("Content-Type") if error.headers else None)
            if tool_log:
                tool_log.record("safe_recon", "completed", path=path, status_code=error.code)
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            item.update(status=None, error=str(error))
            if tool_log:
                tool_log.record("safe_recon", "failed", path=path, error_type=type(error).__name__)
        results.append(item)
    return results

def run_assessment(config: dict[str, Any], report_dir: str | Path = DEFAULT_REPORT_DIR) -> Assessment:
    started = utc_now(); target = config["target"]; agent = config.get("user_agent", "VAPT-MVP-Lab/0.1")
    assessment = Assessment(datetime.now(timezone.utc).strftime("assessment-%Y%m%dT%H%M%SZ"), started, None,
        {**target, "url": target_url(target)}, "running",
        ["scope_allowlist", "http_get", "security_headers", "safe_recon", "passive_verification",
         "configuration_checks", "evidence_and_remediation", "report_summary"])
    tool_log = ToolRunLog(report_dir, assessment.assessment_id, "passive")
    request = urllib.request.Request(assessment.target["url"], headers={"User-Agent": agent})
    tool_log.record("http_get", "started")
    try:
        with urllib.request.urlopen(request, timeout=float(config.get("timeout_seconds", 10))) as response:
            headers = dict(response.headers.items())
            assessment.observations = {"http_status": response.status, "headers": headers,
                "content_type": response.headers.get("Content-Type"), "content_length": response.headers.get("Content-Length"),
                "server": response.headers.get("Server"), "powered_by": response.headers.get("X-Powered-By")}
            tool_log.record("http_get", "completed", status_code=response.status)
            assessment.recon = safe_recon(target, agent, float(config.get("timeout_seconds", 10)), tool_log)
            assessment.findings = assess_headers(headers) + assess_phase3(headers, assessment.recon) + assess_phase4(headers, response.geturl(), assessment.target["url"])
            tool_log.record("security_headers", "completed")
            tool_log.record("passive_verification", "completed")
            tool_log.record("configuration_checks", "completed")
            assessment.status = "completed"
    except urllib.error.HTTPError as error:
        tool_log.record("http_get", "completed", status_code=error.code)
        headers = dict(error.headers.items()) if error.headers else {}; assessment.observations = {"http_status": error.code, "headers": headers}
        assessment.recon = safe_recon(target, agent, float(config.get("timeout_seconds", 10)), tool_log)
        assessment.findings = assess_headers(headers) + assess_phase3(headers, assessment.recon) + assess_phase4(headers, error.geturl() if hasattr(error, "geturl") else assessment.target["url"], assessment.target["url"])
        tool_log.record("security_headers", "completed")
        tool_log.record("passive_verification", "completed")
        tool_log.record("configuration_checks", "completed")
        assessment.errors.append(f"HTTP error {error.code}: {error.reason}"); assessment.status = "completed_with_errors"
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        tool_log.record("http_get", "failed", error_type=type(error).__name__)
        assessment.errors.append(f"Request failed: {error}"); assessment.status = "failed"
    finish_summary(assessment); assessment.completed_at_utc = utc_now(); return assessment

def write_reports(assessment: Assessment, report_dir: Path) -> tuple[Path, Path]:
    report_dir = Path(report_dir)
    json_dir = report_dir / "json"
    markdown_dir = report_dir / "markdown"
    json_dir.mkdir(parents=True, exist_ok=True)
    markdown_dir.mkdir(parents=True, exist_ok=True)
    data = asdict(assessment)
    json_path = json_dir / f"{assessment.assessment_id}.json"; md_path = markdown_dir / f"{assessment.assessment_id}.md"
    json_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    lines = [f"# VAPT MVP Assessment {assessment.assessment_id}", "", f"- Status: **{assessment.status}**",
        f"- Target: `{assessment.target['url']}`", f"- Started (UTC): `{assessment.started_at_utc}`", "",
        "## Summary", "", f"- Findings: **{assessment.summary.get('finding_count', 0)}**",
        f"- Errors: **{assessment.summary.get('error_count', 0)}**", "",
        "## Safe recon", "", "| Path | Status | Content type |", "|---|---:|---|"]
    for x in assessment.recon:
        if "path" in x:
            # Old format
            lines.append(f"| `{x['path']}` | `{x.get('status', 'error')}` | `{x.get('content_type') or '—'}` |")
        elif "url" in x:
            # New format from crawler
            lines.append(f"| `{x['url']}` | `{x.get('status', 'error')}` | `{x.get('method', 'GET')}` |")
        else:
            lines.append(f"| `unknown` | `error` | `—` |")
    lines += ["", "## Findings", ""]
    if assessment.findings:
        for f in assessment.findings: lines += [f"### {f.finding_id} — {f.title}", "", f"Severity: **{f.severity}** | Confidence: **{f.confidence}**", "", f.description, "", f"Remediation: {f.remediation}", ""]
    else: lines += ["No missing security headers were detected.", ""]
    if assessment.errors: lines += ["## Errors", ""] + [f"- {e}" for e in assessment.errors]
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8"); return json_path, md_path

def main() -> int:
    parser = argparse.ArgumentParser(description="Run the non-intrusive VAPT MVP assessment")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--report-dir", type=Path, default=DEFAULT_REPORT_DIR)
    parser.add_argument("--target", type=str, help="target URL (scheme://host:port)")
    args = parser.parse_args()
    try:
        if args.target:
            config = config_for_passive_url(args.target)
        else:
            config = load_config(args.config)
        assessment = run_assessment(config, args.report_dir)
        paths = write_reports(assessment, args.report_dir)
        # Auto-generate professional PDF report
        if PDF_AVAILABLE:
            try:
                pdf_report.generate_pdf(asdict(assessment), args.report_dir)
            except Exception as e:
                print(f"PDF generation warning: {e}", file=sys.stderr)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"Assessment could not start: {error}", file=sys.stderr)
        return 2
    print(json.dumps({"status": assessment.status, "json_report": str(paths[0]),
                      "markdown_report": str(paths[1]),
                      "tool_log": str(args.report_dir / "logs" / f"{assessment.assessment_id}.jsonl")}, indent=2))
    return 0 if assessment.status != "failed" else 1

if __name__ == "__main__": raise SystemExit(main())
