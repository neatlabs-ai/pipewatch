# ⬡ PIPEWATCH

**CI/CD Supply Chain Auditor**

> Scan your pipelines for the exact attack vectors used in the March 2026 supply chain cascade — Trivy → LiteLLM → Telnyx → Cisco → Mercor. Free. Open source. Runs in 60 seconds.

![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Platform: Windows/macOS/Linux](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey)
![Made by NEATLABS](https://img.shields.io/badge/made%20by-NEATLABS%20%C2%B7%20Security%20360%2C%20LLC-brightgreen)

---

## What It Does

PIPEWATCH scans local repositories **or GitHub URLs directly** for supply chain attack vectors across 7 categories and 59+ detection signatures:

| Category | What It Catches |
|---|---|
| **Secrets** | AWS keys, GitHub tokens, PyPI/NPM tokens, PEM blobs, DB strings, Azure creds |
| **Install Hooks** | NPM pre/postinstall, Python `cmdclass` overrides, install script hijacks |
| **Ungated Publish** | PyPI/NPM/Docker/Cargo push with no environment gate or branch guard |
| **Suspicious Commands** | `curl \| bash`, reverse shells, base64 decodes, cron persistence |
| **Excessive Permissions** | `write-all`, id-token write, persist-credentials, package write |
| **Supply Chain** | Actions not pinned to SHA, `pull_request_target`, wildcard runtime versions |
| **Steganography** | Binary files with high Shannon entropy in CI paths (the Telnyx vector) |

After scanning, an AI-generated threat brief (OpenAI key optional) gives you:
- Executive summary
- Top attack vectors with real-world exploit context
- Prioritized remediation steps
- Supply chain risk score (0–10)
- Threat actor TTP alignment (LAPSUS$, TeamTNT, etc.)

---

## Screenshots

> Scan a GitHub repo directly from the UI — no clone required.

---

## Quick Start

```bash
# Install dependencies
pip install customtkinter openai==0.28

# Run
python pipewatch.py
```

**Windows:** Double-click `LAUNCH_PIPEWATCH.bat`

**Requirements:** Python 3.9+

---

## Usage

### Local Repository
1. Click **Browse** or paste a directory path
2. Click **▶ SCAN**

### GitHub Repository (no clone needed)
1. Paste a GitHub URL: `https://github.com/owner/repo`
2. Optionally add a GitHub token for private repos
3. Click **▶ SCAN**

PIPEWATCH downloads the repo zip via the GitHub API, scans it, and auto-cleans the temp files.

### AI Threat Brief (optional)
Paste an OpenAI API key in the Credentials section. Uses `gpt-4.1-nano`. Works on both findings and clean scans.

---

## Exports

| Format | Description |
|---|---|
| **HTML Report** | Dark-themed, client-presentable report with clickable remediation |
| **SARIF 2.1** | GitHub Advanced Security compatible — upload directly to Code Scanning |

---

## Detection Coverage

| Signature Category | Count |
|---|---|
| Secret patterns | 15 |
| Install hook rules | 7 |
| Ungated publish rules | 7 |
| Suspicious command patterns | 14 |
| Excessive permission checks | 6 |
| Supply chain integrity rules | 6 |
| Binary entropy analysis | Shannon entropy ≥ 7.2 bits |

---

## False-Positive Suppression

PIPEWATCH v3.0 ships with a multi-layer false-positive filter that runs before any finding is recorded:

| Filter | What It Catches |
|---|---|
| **Comment detection** | Skips lines starting with `#`, `//`, `*`, `<!--` |
| **Env-var sourcing** | Suppresses `API_KEY = os.getenv("KEY")` — not hardcoded |
| **Placeholder values** | Skips `your_key_here`, `changeme`, `<token>`, `xxx...` and 40+ variants |
| **Value entropy check** | Real secrets are random — entropy < 2.8 bits = template value |
| **Context window** | Looks 4 lines above/below before flagging |
| **Test path downgrade** | `tests/`, `spec/`, `fixtures/`, `__tests__/` get severity lowered one level |
| **Example file downgrade** | `.env.example`, `.env.sample` etc. get severity lowered |
| **base64 context** | Only flags `base64 --decode` when network/exec commands are nearby |
| **chmod context** | Only flags `chmod +x` on suspicious paths (`/tmp/`, `/dev/shm/`) |
| **Known-benign hooks** | `"prepare": "husky install"`, `patch-package` etc. are skipped |
| **Cross-file CI correlation** | Ungated publish only fires if NO workflow file in the repo has a gate |
| **Compressed binary exemption** | `.zip`, `.gz`, `.tar` are never flagged for high entropy |

### .pipewatchignore

Create a `.pipewatchignore` file in your repo root to suppress known false positives:

```
# Suppress entire directories
vendor/
third_party/
legacy/

# Suppress specific files
config/old_keys.yml
docs/examples/

# Wildcard patterns
*.example
*_test.py
```


This tool was built in response to the **March–April 2026 supply chain cascade**:

- **March 19** — Trivy (open-source security scanner) compromised. Credentials harvested from LiteLLM.
- **March 27** — Telnyx SDK poisoned on PyPI using stolen credentials. WAV steganography payload targeting SSH keys, cloud tokens, and Kubernetes secrets.
- **March 31** — 300+ Cisco GitHub repos cloned via malicious GitHub Action.
- **March 31** — LAPSUS$ used LiteLLM credentials to breach Mercor's Tailscale VPN. 4TB exfiltrated including AI training data for OpenAI and Anthropic.

Same week: the axios npm maintainer was social-engineered, shipping a RAT to 100M weekly downloads.

The highest-ROI security work right now is auditing your CI/CD for **unscoped secrets**, **ungated publishes**, and **unreviewed install hooks**.

PIPEWATCH does that in under 60 seconds.

---

## Environment Variables

```bash
# Optional — can also be pasted in the UI
export OPENAI_API_KEY=sk-...
export GITHUB_TOKEN=ghp_...   # required for private repos
```

---

## Scan History

All scan results are stored locally in SQLite at `~/.pipewatch/pipewatch.db`. Load any previous scan from the **History** tab.

---

## Tech Stack

- **UI:** CustomTkinter (dark + light themes)
- **Storage:** SQLite (local, no cloud)
- **AI:** OpenAI API (`gpt-4.1-nano`)
- **Exports:** SARIF 2.1.0, HTML
- **GitHub scanning:** GitHub REST API (zipball)
- **Entropy:** Shannon entropy (Python stdlib only)
- **Zero external dependencies** beyond `customtkinter` and `openai`

---

## License

MIT License

Copyright © 2026 Security 360, LLC DBA NEATLABS

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

**Attribution required:** All copies or substantial portions of the Software must retain the above copyright notice, this permission notice, and the NEATLABS / Security 360, LLC attribution.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.

---

## Contributing

Pull requests welcome. Please open an issue first for major changes.

Areas where contributions are especially useful:
- Additional secret signature patterns
- GitLab CI / Bitbucket Pipelines detection rules
- macOS/Linux `.sh` launcher
- Additional registry coverage (Hex, NuGet, pub.dev)

---

## Author

**Randy** — Founder, Security 360, LLC DBA NEATLABS
Service-Disabled Veteran-Owned Small Business (SDVOSB)
vCISO · CMMC Consultant · 28+ years federal cybersecurity

→ [neatlabs.ai](https://neatlabs.ai) · [github.com/neatlabs-ai](https://github.com/neatlabs-ai)
