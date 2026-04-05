# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| 3.0.x | ✅ Yes |
| < 3.0 | ❌ No |

## Reporting a Vulnerability

If you discover a security vulnerability in PIPEWATCH, please **do not open a public GitHub issue**.

Report it privately to:

**Security 360, LLC / NEATLABS**
Email: security@neatlabs.ai

Please include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

We will acknowledge within 48 hours and aim to release a fix within 14 days for critical issues.

## Scope

In scope:
- Remote code execution via malicious scan targets
- Credential leakage from the scan engine
- SARIF/HTML report injection vulnerabilities
- SQLite injection in scan history

Out of scope:
- Issues requiring physical access to the machine
- Social engineering attacks on maintainers
- Vulnerabilities in third-party dependencies (report to them directly)
