"""
Security Scanner — GHX DevSecOps Platform POC

Simulates shift-left security scanning: SAST, SCA, container image scanning,
and IaC policy-as-code enforcement (OPA-style Terraform checks).
Aligned with GHX Principal DevSecOps Engineer requirements.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import List, Dict, Optional
from enum import Enum


class Severity(Enum):
    CRITICAL = 4
    HIGH = 3
    MEDIUM = 2
    LOW = 1
    INFO = 0


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    title: str
    description: str
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    remediation: str = ""

    def to_dict(self) -> Dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.name,
            "title": self.title,
            "description": self.description,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "remediation": self.remediation,
        }


@dataclass
class ScanResult:
    scan_type: str
    target: str
    findings: List[Finding] = field(default_factory=list)
    passed: bool = True
    summary: Dict = field(default_factory=dict)

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)
        if finding.severity in (Severity.CRITICAL, Severity.HIGH):
            self.passed = False

    def get_summary(self) -> Dict:
        counts = {s.name: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.name] += 1
        return {
            "scan_type": self.scan_type,
            "target": self.target,
            "total_findings": len(self.findings),
            "by_severity": counts,
            "passed": self.passed,
        }


class SASTScanner:
    """Static Application Security Testing — detects code-level vulnerabilities."""

    RULES = {
        "SAST-001": {
            "pattern": "hardcoded_secret",
            "severity": Severity.CRITICAL,
            "title": "Hardcoded Secret Detected",
            "remediation": "Move secrets to environment variables or a secrets manager (AWS Secrets Manager, Vault).",
        },
        "SAST-002": {
            "pattern": "sql_injection",
            "severity": Severity.HIGH,
            "title": "Potential SQL Injection",
            "remediation": "Use parameterised queries or an ORM. Never concatenate user input into SQL strings.",
        },
        "SAST-003": {
            "pattern": "command_injection",
            "severity": Severity.HIGH,
            "title": "Potential Command Injection",
            "remediation": "Avoid shell=True in subprocess calls. Use shlex.quote() for user-supplied arguments.",
        },
        "SAST-004": {
            "pattern": "weak_crypto",
            "severity": Severity.MEDIUM,
            "title": "Weak Cryptographic Algorithm",
            "remediation": "Replace MD5/SHA1 with SHA-256 or stronger. Use AES-256-GCM for symmetric encryption.",
        },
        "SAST-005": {
            "pattern": "debug_enabled",
            "severity": Severity.LOW,
            "title": "Debug Mode Enabled in Production",
            "remediation": "Ensure DEBUG=False in production settings. Use environment-specific configuration.",
        },
    }

    def scan(self, code_snippets: List[Dict]) -> ScanResult:
        """
        Scan code snippets for security issues.
        Each snippet: {"file": str, "line": int, "content": str, "pattern": str}
        """
        result = ScanResult(scan_type="SAST", target="source_code")
        for snippet in code_snippets:
            pattern = snippet.get("pattern", "")
            for rule_id, rule in self.RULES.items():
                if rule["pattern"] == pattern:
                    finding = Finding(
                        rule_id=rule_id,
                        severity=rule["severity"],
                        title=rule["title"],
                        description=f"Found in {snippet.get('file', 'unknown')} at line {snippet.get('line', 0)}: {snippet.get('content', '')}",
                        file_path=snippet.get("file"),
                        line_number=snippet.get("line"),
                        remediation=rule["remediation"],
                    )
                    result.add_finding(finding)
        return result


class SCAScanner:
    """Software Composition Analysis — checks dependencies for known CVEs."""

    VULNERABLE_PACKAGES = {
        "requests": {"<2.28.0": ("CVE-2023-32681", Severity.HIGH, "SSRF via redirect")},
        "cryptography": {"<41.0.0": ("CVE-2023-49083", Severity.HIGH, "NULL pointer dereference")},
        "pillow": {"<10.0.0": ("CVE-2023-44271", Severity.MEDIUM, "Uncontrolled resource consumption")},
        "pyyaml": {"<6.0": ("CVE-2022-1471", Severity.CRITICAL, "Arbitrary code execution via YAML")},
        "django": {"<4.2.0": ("CVE-2023-24580", Severity.HIGH, "DoS via multipart parsing")},
    }

    def _is_vulnerable(self, version: str, constraint: str) -> bool:
        """Simple version comparison for '<X.Y.Z' constraints."""
        constraint_ver = constraint.lstrip("<").strip()
        try:
            pkg_parts = [int(x) for x in version.split(".")]
            con_parts = [int(x) for x in constraint_ver.split(".")]
            # Pad to equal length
            max_len = max(len(pkg_parts), len(con_parts))
            pkg_parts += [0] * (max_len - len(pkg_parts))
            con_parts += [0] * (max_len - len(con_parts))
            return pkg_parts < con_parts
        except ValueError:
            return False

    def scan(self, dependencies: Dict[str, str]) -> ScanResult:
        """
        Scan dependencies dict {package_name: version} for CVEs.
        """
        result = ScanResult(scan_type="SCA", target="dependencies")
        for pkg, version in dependencies.items():
            pkg_lower = pkg.lower()
            if pkg_lower in self.VULNERABLE_PACKAGES:
                for constraint, (cve_id, severity, description) in self.VULNERABLE_PACKAGES[pkg_lower].items():
                    if self._is_vulnerable(version, constraint):
                        finding = Finding(
                            rule_id=cve_id,
                            severity=severity,
                            title=f"Vulnerable dependency: {pkg}=={version}",
                            description=description,
                            remediation=f"Upgrade {pkg} to satisfy {constraint.replace('<', '>=')}",
                        )
                        result.add_finding(finding)
        return result


class ContainerScanner:
    """Container image scanning — checks image layers for vulnerabilities."""

    BASE_IMAGE_RISKS = {
        "ubuntu:18.04": [
            Finding("CVE-2023-1234", Severity.HIGH, "OpenSSL vulnerability", "libssl1.1 < 1.1.1t", remediation="Use ubuntu:22.04 or later"),
        ],
        "python:3.8-slim": [
            Finding("CVE-2023-5678", Severity.MEDIUM, "pip vulnerability", "pip < 23.0", remediation="Upgrade pip to 23.3+"),
        ],
        "node:14-alpine": [
            Finding("CVE-2023-9012", Severity.HIGH, "Node.js vulnerability", "node < 18.0", remediation="Use node:18-alpine or later"),
        ],
    }

    def scan(self, image_name: str, run_as_root: bool = False, exposed_ports: List[int] = None) -> ScanResult:
        result = ScanResult(scan_type="CONTAINER_SCAN", target=image_name)

        # Check base image CVEs
        for base, findings in self.BASE_IMAGE_RISKS.items():
            if base in image_name:
                for f in findings:
                    result.add_finding(f)

        # Check root user
        if run_as_root:
            result.add_finding(Finding(
                rule_id="CONT-001",
                severity=Severity.HIGH,
                title="Container runs as root",
                description="Running as root increases attack surface if container is compromised.",
                remediation="Add USER 1001 in Dockerfile. Use non-root base images.",
            ))

        # Check sensitive ports
        sensitive_ports = {22: "SSH", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis"}
        for port in (exposed_ports or []):
            if port in sensitive_ports:
                result.add_finding(Finding(
                    rule_id="CONT-002",
                    severity=Severity.MEDIUM,
                    title=f"Sensitive port exposed: {port} ({sensitive_ports[port]})",
                    description=f"Port {port} ({sensitive_ports[port]}) should not be exposed in production images.",
                    remediation="Remove sensitive port EXPOSE statements. Use internal service networking.",
                ))

        return result


class IaCPolicyChecker:
    """IaC Policy-as-Code checker (OPA/Conftest-style for Terraform resources)."""

    def check(self, resources: List[Dict]) -> ScanResult:
        """
        Check Terraform-style resource configs for policy violations.
        Each resource: {"type": str, "name": str, "config": dict}
        """
        result = ScanResult(scan_type="IAC_POLICY", target="terraform_resources")

        for resource in resources:
            rtype = resource.get("type", "")
            rname = resource.get("name", "")
            config = resource.get("config", {})

            # S3 bucket checks
            if rtype == "aws_s3_bucket":
                if not config.get("versioning_enabled", False):
                    result.add_finding(Finding(
                        rule_id="IAC-S3-001",
                        severity=Severity.MEDIUM,
                        title=f"S3 bucket '{rname}' versioning disabled",
                        description="Versioning should be enabled for audit and recovery purposes.",
                        remediation="Set versioning { enabled = true } in aws_s3_bucket resource.",
                    ))
                if not config.get("encryption_enabled", False):
                    result.add_finding(Finding(
                        rule_id="IAC-S3-002",
                        severity=Severity.HIGH,
                        title=f"S3 bucket '{rname}' encryption disabled",
                        description="Server-side encryption must be enabled for data at rest.",
                        remediation="Add server_side_encryption_configuration block with AES256 or aws:kms.",
                    ))
                if config.get("public_access", False):
                    result.add_finding(Finding(
                        rule_id="IAC-S3-003",
                        severity=Severity.CRITICAL,
                        title=f"S3 bucket '{rname}' is publicly accessible",
                        description="Public S3 buckets risk data exfiltration and compliance violations.",
                        remediation="Set block_public_acls = true and block_public_policy = true.",
                    ))

            # Security group checks
            if rtype == "aws_security_group":
                ingress = config.get("ingress", [])
                for rule in ingress:
                    if rule.get("cidr") == "0.0.0.0/0" and rule.get("port") not in (80, 443):
                        result.add_finding(Finding(
                            rule_id="IAC-SG-001",
                            severity=Severity.HIGH,
                            title=f"Security group '{rname}' has unrestricted ingress on port {rule.get('port')}",
                            description="Unrestricted ingress (0.0.0.0/0) on non-HTTP ports violates least-privilege.",
                            remediation="Restrict CIDR to known IP ranges. Use security group references instead of CIDRs.",
                        ))

            # EKS cluster checks
            if rtype == "aws_eks_cluster":
                if not config.get("endpoint_private_access", False):
                    result.add_finding(Finding(
                        rule_id="IAC-EKS-001",
                        severity=Severity.MEDIUM,
                        title=f"EKS cluster '{rname}' private endpoint disabled",
                        description="Public-only EKS endpoints increase attack surface.",
                        remediation="Enable endpoint_private_access = true and restrict public CIDR blocks.",
                    ))

        return result


def run_full_security_scan(
    code_snippets: List[Dict],
    dependencies: Dict[str, str],
    image_name: str,
    tf_resources: List[Dict],
    run_as_root: bool = False,
    exposed_ports: List[int] = None,
) -> Dict:
    """Run all security scanners and return aggregated results."""
    sast = SASTScanner().scan(code_snippets)
    sca = SCAScanner().scan(dependencies)
    container = ContainerScanner().scan(image_name, run_as_root, exposed_ports)
    iac = IaCPolicyChecker().check(tf_resources)

    all_passed = all(r.passed for r in [sast, sca, container, iac])
    total_findings = sum(len(r.findings) for r in [sast, sca, container, iac])
    critical_high = sum(
        1 for r in [sast, sca, container, iac]
        for f in r.findings
        if f.severity in (Severity.CRITICAL, Severity.HIGH)
    )

    return {
        "overall_passed": all_passed,
        "total_findings": total_findings,
        "critical_high_count": critical_high,
        "gate_decision": "PASS" if all_passed else "FAIL",
        "scans": {
            "sast": sast.get_summary(),
            "sca": sca.get_summary(),
            "container": container.get_summary(),
            "iac_policy": iac.get_summary(),
        },
    }


if __name__ == "__main__":
    import json

    result = run_full_security_scan(
        code_snippets=[
            {"file": "app.py", "line": 42, "content": "password = 'admin123'", "pattern": "hardcoded_secret"},
        ],
        dependencies={"requests": "2.27.0", "pyyaml": "5.4"},
        image_name="python:3.8-slim",
        tf_resources=[
            {"type": "aws_s3_bucket", "name": "data-bucket", "config": {"encryption_enabled": False, "public_access": True}},
        ],
        run_as_root=True,
    )
    print(json.dumps(result, indent=2))
    print(f"\nSecurity Gate: {result['gate_decision']}")
