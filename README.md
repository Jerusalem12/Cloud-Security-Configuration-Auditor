# Cloud Security Configuration Auditor

**Python · AWS security · IAM · DevSecOps**

An offline, rules-based portfolio prototype that reviews normalized AWS-style configuration snapshots and produces actionable security findings without needing cloud credentials or making network calls.

![Audit workflow](assets/overview.svg)

## Coverage

| Control | Severity | Remediation |
|---|---|---|
| S3 public access block incomplete | High | Enable all four block settings |
| S3 encryption missing | Medium | Configure default encryption |
| IAM user without MFA | High | Enable MFA |
| Security group unrestricted SSH/RDP | High | Restrict administrative ingress |
| CloudTrail logging disabled | High | Enable logging |
| EBS volume unencrypted | Medium | Migrate to encrypted volume |

## Quick start

Python 3.10+; standard library only.

```bash
git clone https://github.com/Jerusalem12/Cloud-Security-Configuration-Auditor.git
cd Cloud-Security-Configuration-Auditor
python auditor.py examples/snapshot.json --out output
python -m unittest discover -s tests -v
```

Open `output/report.html` to inspect findings, or consume `output/findings.json` in a security workflow. Use `--fail-on-high` to return exit status 2 if high-severity findings exist, for CI policy gates.

## Demo

The synthetic snapshot intentionally contains six findings and several passing configurations. It represents a fictional environment, not a real AWS account.

## Architecture

```mermaid
flowchart LR
 A[Normalized JSON snapshot] --> B[Schema validation]
 B --> C[Six security rules]
 C --> D[JSON findings]
 C --> E[HTML report]
 C --> F[Optional CI policy gate]
```

## Scope and limitations

The snapshot schema is a simplified, documented representation, not raw AWS API output. This tool does not enumerate live resources, evaluate effective IAM permissions, verify actual public reachability, or certify compliance. A missing collection is rejected rather than treated as secure. Findings are configuration indicators requiring human review. Use authorized, sanitized snapshots only.

This prototype was developed with AI assistance for portfolio learning. See [schema](docs/schema.md) and [tests](tests/test_auditor.py).
