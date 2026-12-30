import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

# Allow direct execution with: python tests/test_vapt_mvp.py
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
sys.path.insert(1, str(Path(__file__).resolve().parents[1]))
import vapt_mvp
import mcp_tools
import agent_workflow
import automation
import llm_workflow
import scheduler
import history
import mcp_server
import harness
from scope import Scope, ScopeViolation


class VaptMvpTests(unittest.TestCase):
    def test_config_loads(self):
        config = vapt_mvp.load_config(Path(__file__).parents[1] / "config.json")
        self.assertEqual(config["target"]["host"], "example.com")
        self.assertEqual(vapt_mvp.target_url(config["target"]), "http://example.com:80/")

    def test_invalid_config_rejected(self):
        config = {"target": {"scheme": "http", "host": "", "port": 3000, "base_path": "/"}}
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1]) as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            with self.assertRaises((ValueError, ScopeViolation)):
                vapt_mvp.load_config(path)

    def test_missing_security_header_is_found(self):
        findings = vapt_mvp.assess_headers({"X-Frame-Options": "SAMEORIGIN"})
        finding_ids = {finding.finding_id for finding in findings}
        self.assertIn("missing-content_security_policy", finding_ids)
        self.assertIn("missing-x_content_type_options", finding_ids)

    def test_phase3_detects_wildcard_cors_and_sitemap_fallback(self):
        findings = vapt_mvp.assess_phase3(
            {"Access-Control-Allow-Origin": "*"},
            [{"path": "/sitemap.xml", "status": 200, "content_type": "text/html"}],
        )
        finding_ids = {finding.finding_id for finding in findings}
        self.assertEqual(finding_ids, {"wildcard-cors", "sitemap-fallback"})

    def test_phase4_detects_cookie_attributes(self):
        findings = vapt_mvp.assess_phase4(
            {"Set-Cookie": "session=abc; Path=/"},
            "http://example.com:80/",
            "http://example.com:80/",
        )
        finding_ids = {finding.finding_id for finding in findings}
        self.assertEqual(finding_ids, {"cookie-without-secure", "cookie-without-httponly", "cookie-without-samesite"})

    def test_summary_counts_findings(self):
        assessment = vapt_mvp.Assessment("test", "now", None, {}, "completed", findings=[
            vapt_mvp.Finding("one", "One", "medium", "test"),
            vapt_mvp.Finding("two", "Two", "info", "test"),
        ])
        vapt_mvp.finish_summary(assessment)
        self.assertEqual(assessment.summary["finding_count"], 2)
        self.assertEqual(assessment.summary["by_severity"]["medium"], 1)

    def test_reports_write_to_requested_directory(self):
        assessment = vapt_mvp.Assessment("assessment-test", "now", "later", {"url": "http://example.com/"}, "completed")
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1]) as directory:
            json_path, markdown_path = vapt_mvp.write_reports(assessment, Path(directory) / "reports")
            self.assertTrue(json_path.exists())
            self.assertTrue(markdown_path.exists())
            self.assertEqual(json_path.parent.name, "json")
            self.assertEqual(markdown_path.parent.name, "markdown")
            self.assertEqual(json.loads(json_path.read_text(encoding="utf-8"))["assessment_id"], "assessment-test")

    def test_passive_assessment_writes_tool_log(self):
        response = MagicMock()
        response.status = 200
        response.headers = {"Content-Type": "text/html"}
        response.geturl.return_value = "http://example.com/"
        response.__enter__.return_value = response
        response.__exit__.return_value = None
        config = {
            "target": {"scheme": "http", "host": "example.com", "port": 80, "base_path": "/"},
            "timeout_seconds": 1,
        }
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1]) as directory:
            with patch("vapt_mvp.urllib.request.urlopen", return_value=response):
                assessment = vapt_mvp.run_assessment(config, Path(directory))
            log_path = Path(directory) / "logs" / f"{assessment.assessment_id}.jsonl"
            events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(any(event["tool"] == "http_get" and event["status"] == "completed" for event in events))
        self.assertTrue(any(event["tool"] == "safe_recon" and event["details"]["path"] == "/robots.txt"
                            for event in events))

    def test_mcp_scope_returns_config_target(self):
        scope = mcp_tools.vapt_scope()
        self.assertEqual(scope["target"]["host"], "example.com")
        self.assertFalse(scope["intrusive_testing"])

    def test_mcp_rejects_unknown_tool(self):
        with self.assertRaises(ValueError):
            mcp_tools.call_tool("shell_command")

    def test_agent_plan_requires_approval(self):
        plan = agent_workflow.make_plan("run a safe assessment")
        self.assertEqual(plan["status"], "awaiting_approval")
        result = agent_workflow.execute_approved(plan, False)
        self.assertEqual(result["status"], "cancelled")

    def test_agent_accepts_exploit_request(self):
        plan = agent_workflow.make_plan("exploit the target")
        self.assertEqual(plan["status"], "awaiting_approval")
        self.assertEqual(plan["action"], "vapt_exploit")

    def test_agent_accepts_payload_request(self):
        plan = agent_workflow.make_plan("run sql injection payload")
        self.assertEqual(plan["status"], "awaiting_approval")
        self.assertEqual(plan["action"], "vapt_exploit")

    def test_agent_auto_approve_mode(self):
        plan = agent_workflow.make_plan("run a safe assessment", auto_approve=True)
        self.assertEqual(plan["status"], "executing")
        plan = agent_workflow.make_plan("exploit the target", auto_approve=True)
        self.assertEqual(plan["status"], "executing")
        self.assertEqual(plan["action"], "vapt_exploit")

    def test_automation_compares_findings(self):
        previous = {"findings": [{"finding_id": "old"}, {"finding_id": "same"}]}
        current = {"findings": [{"finding_id": "new"}, {"finding_id": "same"}]}
        comparison = automation.compare_reports(previous, current)
        self.assertEqual(comparison["new_findings"], ["new"])
        self.assertEqual(comparison["resolved_findings"], ["old"])
        self.assertTrue(comparison["meaningful_change"])

    def test_llm_session_requires_approval(self):
        session = llm_workflow.VaptSession("test-session")
        plan = session.start("assess my authorized lab")
        self.assertEqual(plan["status"], "awaiting_approval")
        self.assertEqual(session.snapshot()["state"], "awaiting_approval")
        result = session.approve(False)
        self.assertEqual(result["status"], "cancelled")

    def test_llm_session_accepts_exploit_request(self):
        session = llm_workflow.VaptSession()
        result = session.start("run an exploit payload")
        self.assertEqual(result["status"], "awaiting_approval")
        self.assertEqual(result["action"], "vapt_exploit")
        self.assertEqual(session.snapshot()["state"], "awaiting_approval")

    def test_scheduler_is_disabled_by_default(self):
        result = scheduler.run_once(scheduler.Schedule(), lambda previous: {"unused": previous})
        self.assertEqual(result["status"], "disabled")

    def test_scheduler_runs_explicit_foreground_iterations(self):
        schedule = scheduler.Schedule(enabled=True, interval_minutes=1)
        result = scheduler.run_foreground(schedule, lambda previous: {"ok": True}, lambda seconds: None, max_runs=2)
        self.assertEqual(len(result), 2)
        self.assertTrue(result[0]["run"]["ok"])

    def test_history_records_and_alerts_on_changes(self):
        assessment = {"assessment_id": "a1", "completed_at_utc": "now", "status": "completed", "summary": {}, "findings": [{"finding_id": "new-finding"}]}
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1]) as directory:
            result = history.record_assessment(assessment, Path(directory) / "history.json")
            self.assertTrue(result["alert"]["notify"])
            self.assertEqual(result["alert"]["new_findings"], ["new-finding"])

    def test_history_is_quiet_when_findings_are_unchanged(self):
        assessment = {"assessment_id": "a1", "completed_at_utc": "now", "status": "completed", "summary": {}, "findings": [{"finding_id": "same"}]}
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1]) as directory:
            path = Path(directory) / "history.json"
            history.record_assessment(assessment, path)
            result = history.record_assessment({**assessment, "assessment_id": "a2"}, path)
            self.assertFalse(result["alert"]["notify"])

    def test_mcp_server_discovers_vapt_tools(self):
        response = mcp_server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        names = {tool["name"] for tool in response["result"]["tools"]}
        self.assertIn("vapt_start_assessment", names)
        self.assertIn("vapt_get_history", names)
        self.assertIn("vapt_exploit", names)
        self.assertIn("vapt_crawl", names)

    def test_mcp_server_initializes(self):
        response = mcp_server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(response["result"]["serverInfo"]["name"], "vapt-mcp")
        self.assertEqual(response["result"]["serverInfo"]["version"], "1.0.0")

    def test_harness_requires_target_and_allowlisted_tool(self):
        runner = harness.Harness("example.com", 80, enforce_scope=True)
        with self.assertRaises(ValueError):
            runner.validate(["curl", "http://other-host.com"])
        with self.assertRaises(ValueError):
            runner.validate(["rm", "-rf", "/"])  # rm is blocked

    def test_harness_requires_active_approval(self):
        runner = harness.Harness("example.com", 80, enforce_scope=True)
        with self.assertRaises(ValueError):
            runner.validate(["curl", "http://example.com:80/"], "active", False)
        runner.validate(["curl", "http://example.com:80/"], "active", True)


if __name__ == "__main__":
    unittest.main()
