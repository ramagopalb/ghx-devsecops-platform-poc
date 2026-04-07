"""
Pipeline Engine — GHX DevSecOps Platform POC

CI/CD pipeline orchestrator with SAST/SCA/DAST security gates, ArgoCD GitOps
deployment simulation, DORA metric tracking, and automated rollback.
Aligned with GHX Principal DevSecOps Engineer requirements.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Callable
from enum import Enum
from datetime import datetime, timezone
import time


class StageStatus(Enum):
    PENDING = "pending"
    RUNNING = "running"
    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"


class DeploymentStrategy(Enum):
    CANARY = "canary"
    BLUE_GREEN = "blue_green"
    ROLLING = "rolling"
    RECREATE = "recreate"


@dataclass
class StageResult:
    name: str
    status: StageStatus
    duration_ms: int = 0
    output: Dict = field(default_factory=dict)
    error: Optional[str] = None


@dataclass
class PipelineRun:
    pipeline_id: str
    commit_sha: str
    branch: str
    triggered_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    stages: List[StageResult] = field(default_factory=list)
    status: StageStatus = StageStatus.PENDING
    deployment_environment: Optional[str] = None
    rollback_triggered: bool = False

    def add_stage(self, result: StageResult) -> None:
        self.stages.append(result)
        if result.status == StageStatus.FAILED:
            self.status = StageStatus.FAILED

    def is_successful(self) -> bool:
        return all(s.status in (StageStatus.PASSED, StageStatus.SKIPPED) for s in self.stages)

    def get_lead_time_seconds(self) -> float:
        """Lead time from trigger to last stage completion."""
        if not self.stages:
            return 0.0
        return sum(s.duration_ms for s in self.stages) / 1000.0

    def to_dict(self) -> Dict:
        return {
            "pipeline_id": self.pipeline_id,
            "commit_sha": self.commit_sha,
            "branch": self.branch,
            "triggered_at": self.triggered_at.isoformat(),
            "status": self.status.value,
            "stages": [
                {
                    "name": s.name,
                    "status": s.status.value,
                    "duration_ms": s.duration_ms,
                    "error": s.error,
                }
                for s in self.stages
            ],
            "deployment_environment": self.deployment_environment,
            "rollback_triggered": self.rollback_triggered,
            "lead_time_seconds": self.get_lead_time_seconds(),
        }


class DORATracker:
    """Tracks DORA metrics: deployment frequency, lead time, MTTR, change failure rate."""

    def __init__(self):
        self.deployments: List[Dict] = []
        self.incidents: List[Dict] = []

    def record_deployment(self, run: PipelineRun, environment: str = "production") -> None:
        self.deployments.append({
            "pipeline_id": run.pipeline_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "environment": environment,
            "success": run.is_successful(),
            "lead_time_seconds": run.get_lead_time_seconds(),
        })

    def record_incident(self, incident_id: str, started_at: datetime, resolved_at: datetime) -> None:
        duration = (resolved_at - started_at).total_seconds()
        self.incidents.append({
            "incident_id": incident_id,
            "started_at": started_at.isoformat(),
            "resolved_at": resolved_at.isoformat(),
            "duration_seconds": duration,
        })

    def get_deployment_frequency(self) -> Dict:
        prod_deploys = [d for d in self.deployments if d["environment"] == "production"]
        count = len(prod_deploys)
        if count == 0:
            return {"count": 0, "band": "low", "description": "Fewer than once per month"}
        # For POC purposes, classify based on count
        if count >= 10:
            band = "elite"
            description = "Multiple deploys per day"
        elif count >= 5:
            band = "high"
            description = "Once per day to once per week"
        elif count >= 2:
            band = "medium"
            description = "Once per week to once per month"
        else:
            band = "low"
            description = "Fewer than once per month"
        return {"count": count, "band": band, "description": description}

    def get_mean_lead_time(self) -> Dict:
        prod_deploys = [d for d in self.deployments if d["environment"] == "production"]
        if not prod_deploys:
            return {"mean_seconds": 0, "band": "unknown"}
        mean_lt = sum(d["lead_time_seconds"] for d in prod_deploys) / len(prod_deploys)
        if mean_lt <= 3600:
            band = "elite"
        elif mean_lt <= 86400:
            band = "high"
        elif mean_lt <= 604800:
            band = "medium"
        else:
            band = "low"
        return {"mean_seconds": mean_lt, "band": band}

    def get_change_failure_rate(self) -> Dict:
        prod_deploys = [d for d in self.deployments if d["environment"] == "production"]
        if not prod_deploys:
            return {"rate": 0.0, "band": "unknown"}
        failures = sum(1 for d in prod_deploys if not d["success"])
        rate = failures / len(prod_deploys)
        if rate <= 0.05:
            band = "elite"
        elif rate <= 0.10:
            band = "high"
        elif rate <= 0.15:
            band = "medium"
        else:
            band = "low"
        return {"rate": rate, "failures": failures, "total": len(prod_deploys), "band": band}

    def get_mttr(self) -> Dict:
        if not self.incidents:
            return {"mean_seconds": 0, "band": "unknown"}
        mean_mttr = sum(i["duration_seconds"] for i in self.incidents) / len(self.incidents)
        if mean_mttr <= 3600:
            band = "elite"
        elif mean_mttr <= 86400:
            band = "high"
        elif mean_mttr <= 604800:
            band = "medium"
        else:
            band = "low"
        return {"mean_seconds": mean_mttr, "band": band}

    def get_dora_report(self) -> Dict:
        return {
            "deployment_frequency": self.get_deployment_frequency(),
            "lead_time_for_changes": self.get_mean_lead_time(),
            "change_failure_rate": self.get_change_failure_rate(),
            "mean_time_to_restore": self.get_mttr(),
        }


class GitOpsDeployer:
    """Simulates ArgoCD GitOps deployment with canary/blue-green strategies."""

    def __init__(self, strategy: DeploymentStrategy = DeploymentStrategy.CANARY):
        self.strategy = strategy
        self.deployment_history: List[Dict] = []

    def deploy(
        self,
        image_tag: str,
        environment: str,
        health_check_fn: Optional[Callable[[], bool]] = None,
        rollback_threshold: float = 0.05,
    ) -> Dict:
        deployment = {
            "image_tag": image_tag,
            "environment": environment,
            "strategy": self.strategy.value,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "status": "pending",
            "rollback": False,
        }

        if self.strategy == DeploymentStrategy.CANARY:
            result = self._canary_deploy(image_tag, environment, health_check_fn, rollback_threshold)
        elif self.strategy == DeploymentStrategy.BLUE_GREEN:
            result = self._blue_green_deploy(image_tag, environment, health_check_fn)
        else:
            result = self._rolling_deploy(image_tag, environment, health_check_fn)

        deployment.update(result)
        deployment["completed_at"] = datetime.now(timezone.utc).isoformat()
        self.deployment_history.append(deployment)
        return deployment

    def _canary_deploy(self, image_tag: str, environment: str, health_fn, threshold: float) -> Dict:
        canary_weights = [10, 25, 50, 75, 100]
        for weight in canary_weights:
            # Simulate health check at each stage
            if health_fn is not None:
                healthy = health_fn()
            else:
                healthy = True
            if not healthy:
                return {
                    "status": "rolled_back",
                    "rollback": True,
                    "stopped_at_weight": weight,
                    "reason": f"Health check failed at {weight}% canary traffic",
                }
        return {"status": "deployed", "rollback": False, "final_weight": 100}

    def _blue_green_deploy(self, image_tag: str, environment: str, health_fn) -> Dict:
        # Deploy to green, validate, then switch
        if health_fn is not None:
            healthy = health_fn()
        else:
            healthy = True
        if healthy:
            return {"status": "deployed", "rollback": False, "active_slot": "green"}
        else:
            return {"status": "rolled_back", "rollback": True, "active_slot": "blue", "reason": "Green health check failed"}

    def _rolling_deploy(self, image_tag: str, environment: str, health_fn) -> Dict:
        if health_fn is not None:
            healthy = health_fn()
        else:
            healthy = True
        if healthy:
            return {"status": "deployed", "rollback": False}
        else:
            return {"status": "rolled_back", "rollback": True, "reason": "Rolling deployment health check failed"}


class PipelineEngine:
    """
    Full CI/CD pipeline engine with shift-left security gates.
    Stages: checkout → lint → unit_test → sast → sca → build → container_scan → deploy → smoke_test
    """

    def __init__(self, dora_tracker: Optional[DORATracker] = None):
        self.dora_tracker = dora_tracker or DORATracker()
        self.deployer = GitOpsDeployer()

    def _run_stage(self, name: str, fn: Callable[[], Dict], gate: bool = False) -> StageResult:
        start = time.time()
        try:
            output = fn()
            duration_ms = int((time.time() - start) * 1000)
            passed = output.get("passed", True)
            status = StageStatus.PASSED if passed else StageStatus.FAILED
            error = output.get("error") if not passed else None
            return StageResult(name=name, status=status, duration_ms=duration_ms, output=output, error=error)
        except Exception as e:
            duration_ms = int((time.time() - start) * 1000)
            return StageResult(name=name, status=StageStatus.FAILED, duration_ms=duration_ms, error=str(e))

    def run(
        self,
        commit_sha: str,
        branch: str,
        sast_findings_count: int = 0,
        sca_critical_count: int = 0,
        container_vulnerabilities: int = 0,
        unit_test_pass_rate: float = 1.0,
        smoke_test_passed: bool = True,
        deploy_environment: str = "staging",
    ) -> PipelineRun:
        pipeline_id = f"pipeline-{commit_sha[:8]}-{branch}"
        run = PipelineRun(pipeline_id=pipeline_id, commit_sha=commit_sha, branch=branch)

        # Stage 1: Checkout
        run.add_stage(self._run_stage("checkout", lambda: {"passed": True, "commit": commit_sha}))
        if run.status == StageStatus.FAILED:
            return run

        # Stage 2: Lint
        run.add_stage(self._run_stage("lint", lambda: {"passed": True, "violations": 0}))

        # Stage 3: Unit Tests
        def _unit_tests():
            passed = unit_test_pass_rate >= 0.95
            return {"passed": passed, "pass_rate": unit_test_pass_rate, "error": "Test pass rate below 95%" if not passed else None}
        run.add_stage(self._run_stage("unit_tests", _unit_tests))
        if run.status == StageStatus.FAILED:
            return run

        # Stage 4: SAST Gate
        def _sast():
            passed = sast_findings_count == 0
            return {"passed": passed, "findings": sast_findings_count, "error": f"{sast_findings_count} SAST findings block merge" if not passed else None}
        run.add_stage(self._run_stage("sast_gate", _sast, gate=True))
        if run.status == StageStatus.FAILED:
            return run

        # Stage 5: SCA Gate
        def _sca():
            passed = sca_critical_count == 0
            return {"passed": passed, "critical_cves": sca_critical_count, "error": f"{sca_critical_count} critical CVEs found" if not passed else None}
        run.add_stage(self._run_stage("sca_gate", _sca, gate=True))
        if run.status == StageStatus.FAILED:
            return run

        # Stage 6: Build
        run.add_stage(self._run_stage("docker_build", lambda: {"passed": True, "image_tag": f"app:{commit_sha[:8]}"}))

        # Stage 7: Container Scan
        def _container_scan():
            passed = container_vulnerabilities == 0
            return {"passed": passed, "vulnerabilities": container_vulnerabilities, "error": f"{container_vulnerabilities} container vulnerabilities" if not passed else None}
        run.add_stage(self._run_stage("container_scan", _container_scan, gate=True))
        if run.status == StageStatus.FAILED:
            return run

        # Stage 8: Deploy
        deploy_result = self.deployer.deploy(f"app:{commit_sha[:8]}", deploy_environment)
        deployed = deploy_result["status"] == "deployed"
        run.add_stage(StageResult(
            name=f"deploy_{deploy_environment}",
            status=StageStatus.PASSED if deployed else StageStatus.FAILED,
            duration_ms=100,
            output=deploy_result,
        ))
        run.deployment_environment = deploy_environment
        if not deployed:
            run.status = StageStatus.FAILED
            run.rollback_triggered = deploy_result.get("rollback", False)
            return run

        # Stage 9: Smoke Tests
        def _smoke():
            return {"passed": smoke_test_passed, "error": "Smoke tests failed post-deploy" if not smoke_test_passed else None}
        run.add_stage(self._run_stage("smoke_tests", _smoke))

        if run.is_successful():
            run.status = StageStatus.PASSED
            if deploy_environment == "production":
                self.dora_tracker.record_deployment(run, environment="production")

        return run


if __name__ == "__main__":
    import json

    tracker = DORATracker()
    engine = PipelineEngine(dora_tracker=tracker)

    # Simulate several pipeline runs
    runs = [
        engine.run("abc123def456", "main", deploy_environment="production"),
        engine.run("def456ghi789", "main", deploy_environment="production"),
        engine.run("ghi789jkl012", "feature/fix", sast_findings_count=2),
        engine.run("jkl012mno345", "main", deploy_environment="production"),
    ]

    print("=== Pipeline Results ===")
    for r in runs:
        print(f"  {r.pipeline_id}: {r.status.value} | lead_time={r.get_lead_time_seconds():.2f}s")

    print("\n=== DORA Metrics ===")
    print(json.dumps(tracker.get_dora_report(), indent=2))
