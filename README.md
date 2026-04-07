# GHX DevSecOps Platform POC

## Overview

A self-contained DevSecOps platform demonstrating enterprise-grade CI/CD security automation, shift-left security integration, GitOps pipeline orchestration, FinOps cost governance, and DORA metrics tracking — directly aligned with GHX's Principal DevSecOps Engineer requirements.

## Architecture

```
ghx-devsecops-platform-poc/
├── pipeline_engine.py        # CI/CD pipeline orchestrator with SAST/SCA/DAST gates
├── security_scanner.py       # Shift-left security: SAST, SCA, container scan simulation
├── finops_governor.py        # FinOps cost governance: tagging, rightsizing, cost gates
├── dora_tracker.py           # DORA metrics: deployment frequency, lead time, MTTR, CFR
├── compliance_framework.py   # HIPAA/SOC2/GDPR control mapping and evidence collection
├── tests/
│   └── test_devsecops.py     # 20 comprehensive tests
├── requirements.txt
├── .gitignore
└── README.md
```

## Key Components

### Pipeline Engine (`pipeline_engine.py`)
- CI/CD pipeline orchestrator with configurable stages
- SAST, SCA, DAST, and container scanning gates
- ArgoCD GitOps deployment simulation
- Automated rollback on gate failure
- DORA metric event emission

### Security Scanner (`security_scanner.py`)
- SAST analysis: detects hardcoded secrets, SQL injection, command injection patterns
- SCA analysis: checks known vulnerable dependency versions
- Container image scanning: layer vulnerability simulation
- IaC policy-as-code (OPA-style): Terraform resource compliance checks
- Severity scoring: CRITICAL / HIGH / MEDIUM / LOW

### FinOps Governor (`finops_governor.py`)
- Cost tagging enforcement: validates required tags on all resources
- Rightsizing recommendations: identifies over-provisioned instances
- Cost estimation per pipeline run (Infracost-style)
- Monthly spend aggregation and threshold alerting
- Cloud cost optimisation scoring

### DORA Tracker (`dora_tracker.py`)
- Deployment frequency calculation (elite/high/medium/low performance bands)
- Lead time for changes tracking
- Mean time to restore (MTTR) computation
- Change failure rate measurement
- DORA performance band classification per Google DevOps Research

### Compliance Framework (`compliance_framework.py`)
- HIPAA, SOC2 Type II, and GDPR control mapping
- Automated evidence collection from pipeline events
- Compliance score calculation per framework
- Audit package generation
- Gap analysis and remediation recommendations

## Technologies Demonstrated

| Technology | Usage |
|---|---|
| GitHub Actions / CI/CD | Pipeline stage orchestration |
| SAST (Bandit/Semgrep pattern) | Static code analysis gates |
| SCA (Safety/Trivy pattern) | Dependency vulnerability scanning |
| ArgoCD GitOps | Deployment promotion simulation |
| Terraform + OPA | IaC policy-as-code enforcement |
| FinOps / Infracost | Cost governance automation |
| DORA Metrics | Delivery performance measurement |
| HIPAA/SOC2/GDPR | Compliance framework automation |
| AWS (IAM, GuardDuty, Security Hub) | Cloud security posture management |
| Prometheus / Grafana | Observability and alerting |

## Running the POC

```bash
pip install -r requirements.txt
python pipeline_engine.py
python -m pytest tests/ -v
```

## DORA Performance Targets

| Metric | Target | Current |
|---|---|---|
| Deployment Frequency | Daily | Configurable |
| Lead Time | < 1 hour | Measured |
| MTTR | < 1 hour | Measured |
| Change Failure Rate | < 5% | Measured |
