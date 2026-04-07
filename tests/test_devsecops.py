"""
Tests for GHX DevSecOps Platform POC.
20 comprehensive tests covering security scanning, pipeline engine, and DORA metrics.
"""

import pytest
from datetime import datetime, timezone, timedelta

from security_scanner import (
    SASTScanner, SCAScanner, ContainerScanner, IaCPolicyChecker,
    Severity, Finding, ScanResult, run_full_security_scan,
)
from pipeline_engine import (
    PipelineEngine, DORATracker, GitOpsDeployer,
    StageStatus, DeploymentStrategy, PipelineRun,
)


# ─── SAST Tests ───────────────────────────────────────────────────────────────

class TestSASTScanner:
    def test_detects_hardcoded_secret(self):
        scanner = SASTScanner()
        result = scanner.scan([{"file": "app.py", "line": 10, "content": "password='secret'", "pattern": "hardcoded_secret"}])
        assert len(result.findings) == 1
        assert result.findings[0].severity == Severity.CRITICAL

    def test_detects_sql_injection(self):
        scanner = SASTScanner()
        result = scanner.scan([{"file": "db.py", "line": 5, "content": "query = f'SELECT * FROM {table}'", "pattern": "sql_injection"}])
        assert len(result.findings) == 1
        assert result.findings[0].severity == Severity.HIGH

    def test_no_findings_clean_code(self):
        scanner = SASTScanner()
        result = scanner.scan([])
        assert len(result.findings) == 0
        assert result.passed is True

    def test_critical_finding_fails_gate(self):
        scanner = SASTScanner()
        result = scanner.scan([{"file": "app.py", "line": 1, "content": "key='abc'", "pattern": "hardcoded_secret"}])
        assert result.passed is False

    def test_low_severity_does_not_fail_gate(self):
        scanner = SASTScanner()
        result = scanner.scan([{"file": "config.py", "line": 1, "content": "DEBUG=True", "pattern": "debug_enabled"}])
        assert result.passed is True
        assert len(result.findings) == 1
        assert result.findings[0].severity == Severity.LOW


# ─── SCA Tests ────────────────────────────────────────────────────────────────

class TestSCAScanner:
    def test_detects_vulnerable_requests(self):
        scanner = SCAScanner()
        result = scanner.scan({"requests": "2.27.0"})
        assert len(result.findings) == 1
        assert result.findings[0].severity == Severity.HIGH

    def test_detects_critical_pyyaml(self):
        scanner = SCAScanner()
        result = scanner.scan({"pyyaml": "5.4"})
        assert len(result.findings) == 1
        assert result.findings[0].severity == Severity.CRITICAL

    def test_clean_dependencies_pass(self):
        scanner = SCAScanner()
        result = scanner.scan({"requests": "2.30.0", "pyyaml": "6.0.1"})
        assert len(result.findings) == 0
        assert result.passed is True

    def test_multiple_vulnerable_deps(self):
        scanner = SCAScanner()
        result = scanner.scan({"requests": "2.20.0", "pyyaml": "5.1"})
        assert len(result.findings) == 2

    def test_scan_result_summary_structure(self):
        scanner = SCAScanner()
        result = scanner.scan({"pyyaml": "5.0"})
        summary = result.get_summary()
        assert "total_findings" in summary
        assert "by_severity" in summary
        assert "passed" in summary


# ─── Container Scan Tests ─────────────────────────────────────────────────────

class TestContainerScanner:
    def test_clean_image_passes(self):
        scanner = ContainerScanner()
        result = scanner.scan("myapp:latest")
        assert result.passed is True

    def test_root_user_flagged(self):
        scanner = ContainerScanner()
        result = scanner.scan("myapp:latest", run_as_root=True)
        root_findings = [f for f in result.findings if f.rule_id == "CONT-001"]
        assert len(root_findings) == 1
        assert root_findings[0].severity == Severity.HIGH

    def test_sensitive_port_flagged(self):
        scanner = ContainerScanner()
        result = scanner.scan("myapp:latest", exposed_ports=[3306])
        port_findings = [f for f in result.findings if f.rule_id == "CONT-002"]
        assert len(port_findings) == 1

    def test_http_port_not_flagged(self):
        scanner = ContainerScanner()
        result = scanner.scan("myapp:latest", exposed_ports=[80, 443])
        port_findings = [f for f in result.findings if f.rule_id == "CONT-002"]
        assert len(port_findings) == 0


# ─── IaC Policy Tests ─────────────────────────────────────────────────────────

class TestIaCPolicyChecker:
    def test_public_s3_flagged_critical(self):
        checker = IaCPolicyChecker()
        result = checker.check([{"type": "aws_s3_bucket", "name": "data", "config": {"public_access": True, "encryption_enabled": True}}])
        critical_findings = [f for f in result.findings if f.severity == Severity.CRITICAL]
        assert len(critical_findings) >= 1

    def test_encrypted_versioned_s3_passes(self):
        checker = IaCPolicyChecker()
        result = checker.check([{"type": "aws_s3_bucket", "name": "safe-bucket", "config": {"versioning_enabled": True, "encryption_enabled": True, "public_access": False}}])
        assert len(result.findings) == 0

    def test_eks_private_endpoint_flagged(self):
        checker = IaCPolicyChecker()
        result = checker.check([{"type": "aws_eks_cluster", "name": "prod", "config": {"endpoint_private_access": False}}])
        eks_findings = [f for f in result.findings if "EKS" in f.rule_id]
        assert len(eks_findings) >= 1


# ─── Pipeline Engine Tests ────────────────────────────────────────────────────

class TestPipelineEngine:
    def test_clean_pipeline_passes(self):
        engine = PipelineEngine()
        run = engine.run("abc123", "main", deploy_environment="staging")
        assert run.is_successful()
        assert run.status == StageStatus.PASSED

    def test_sast_gate_blocks_pipeline(self):
        engine = PipelineEngine()
        run = engine.run("def456", "feature/x", sast_findings_count=3)
        assert run.status == StageStatus.FAILED
        sast_stage = next((s for s in run.stages if s.name == "sast_gate"), None)
        assert sast_stage is not None
        assert sast_stage.status == StageStatus.FAILED

    def test_sca_critical_blocks_pipeline(self):
        engine = PipelineEngine()
        run = engine.run("ghi789", "main", sca_critical_count=1)
        assert run.status == StageStatus.FAILED

    def test_pipeline_run_has_lead_time(self):
        engine = PipelineEngine()
        run = engine.run("jkl012", "main")
        assert run.get_lead_time_seconds() >= 0


# ─── DORA Tracker Tests ───────────────────────────────────────────────────────

class TestDORATracker:
    def _make_run(self, commit: str) -> PipelineRun:
        engine = PipelineEngine()
        return engine.run(commit, "main", deploy_environment="production")

    def test_deployment_frequency_recorded(self):
        tracker = DORATracker()
        engine = PipelineEngine(dora_tracker=tracker)
        engine.run("aaa111", "main", deploy_environment="production")
        engine.run("bbb222", "main", deploy_environment="production")
        freq = tracker.get_deployment_frequency()
        assert freq["count"] == 2

    def test_change_failure_rate_calculation(self):
        tracker = DORATracker()
        engine = PipelineEngine(dora_tracker=tracker)
        # 3 successful, 0 failed (failed pipelines don't reach production deploy)
        for sha in ["c1", "c2", "c3"]:
            engine.run(sha, "main", deploy_environment="production")
        cfr = tracker.get_change_failure_rate()
        assert cfr["rate"] == 0.0
        assert cfr["band"] == "elite"

    def test_mttr_calculation(self):
        tracker = DORATracker()
        now = datetime.now(timezone.utc)
        tracker.record_incident("INC-001", now - timedelta(minutes=30), now)
        mttr = tracker.get_mttr()
        assert mttr["mean_seconds"] == pytest.approx(1800, abs=5)
        assert mttr["band"] == "elite"

    def test_dora_report_has_all_four_metrics(self):
        tracker = DORATracker()
        report = tracker.get_dora_report()
        assert "deployment_frequency" in report
        assert "lead_time_for_changes" in report
        assert "change_failure_rate" in report
        assert "mean_time_to_restore" in report
