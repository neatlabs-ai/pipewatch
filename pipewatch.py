#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║  PIPEWATCH v3.0 — CI/CD Supply Chain Auditor                  ║
║  NEATLABS | Security 360, LLC (SDVOSB)                        ║
║  MIT License — github.com/neatlabs-ai/pipewatch                ║
╚══════════════════════════════════════════════════════════════════╝
  New in v2.0:
  · GitHub URL scanning (no local clone required)
  · Shannon entropy analysis on binaries
  · Per-finding remediation guidance
  · SARIF 2.1 export (GitHub Advanced Security compatible)
  · Scan history tab with re-load
  · Windows 11 / Dark theme toggle
  · Larger, cleaner UI
"""

import customtkinter as ctk
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import threading
import sqlite3
import os
import re
import json
import math
import time
import datetime
import webbrowser
import zipfile
import tempfile
import shutil
import io
import urllib.request
import urllib.error
from pathlib import Path
import openai

# ─────────────────────────────────────────────────────────────────
# THEMES
# ─────────────────────────────────────────────────────────────────


# ─────────────────────────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────────────────────────

APP_NAME = "PIPEWATCH"
VERSION  = "v3.0"
COMPANY  = "NEATLABS  ·  Security 360, LLC"
DB_PATH  = os.path.join(os.path.expanduser("~"), ".pipewatch", "pipewatch.db")

openai.api_key = os.getenv("OPENAI_API_KEY", "")

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# ─────────────────────────────────────────────────────────────────
# REMEDIATION GUIDANCE
# ─────────────────────────────────────────────────────────────────

REMEDIATION = {
    "Secrets": (
        "IMMEDIATE: Revoke and rotate the exposed credential now — assume it is compromised.\n"
        "1. Remove the secret from source code and git history (use git filter-repo or BFG).\n"
        "2. Move to environment variables, GitHub Actions Secrets, or a vault (HashiCorp Vault, AWS Secrets Manager).\n"
        "3. Add pre-commit scanning: install detect-secrets or git-secrets.\n"
        "4. Enable GitHub secret scanning alerts on the repository."
    ),
    "Install Hooks": (
        "AUDIT: Review the hook script line-by-line for any remote fetch, exec, or data exfil.\n"
        "1. Remove postinstall/preinstall scripts entirely if not strictly required.\n"
        "2. If needed, ensure the hook only runs deterministic, local operations.\n"
        "3. Pin all package versions to exact SHAs in package-lock.json / poetry.lock.\n"
        "4. Enable npm audit --audit-level=high in CI and block on failures."
    ),
    "Ungated Publish": (
        "GATE YOUR PIPELINE: A single compromised token can publish malicious packages to millions.\n"
        "1. Add an 'environment:' block with required reviewers to every publish job.\n"
        "2. Restrict publishes to protected branches (main / release/*) using branch conditions.\n"
        "3. Require PyPI/npm Trusted Publishers (OIDC) — eliminates long-lived tokens.\n"
        "4. Enable two-factor authentication on all registry accounts."
    ),
    "Suspicious Commands": (
        "REMOVE OR REPLACE immediately — pipe-to-shell is the #1 supply chain attack vector.\n"
        "1. Replace 'curl | bash' with verified package manager installs.\n"
        "2. If downloading artifacts, verify checksums (sha256sum) before executing.\n"
        "3. Audit all .sh scripts committed to the repo for remote execution patterns.\n"
        "4. Use container images pinned by digest instead of installing tools at runtime."
    ),
    "Excessive Permissions": (
        "PRINCIPLE OF LEAST PRIVILEGE: Overprivileged workflows are a prime lateral movement target.\n"
        "1. Replace 'permissions: write-all' with explicit, minimal per-job permissions.\n"
        "2. Remove 'persist-credentials: true' unless strictly required for a subsequent step.\n"
        "3. Scope id-token: write only to jobs that actually need OIDC cloud auth.\n"
        "4. Audit all tokens passed between jobs — prefer short-lived OIDC over PATs."
    ),
    "Supply Chain": (
        "PIN EVERYTHING: Unpinned actions are the GitHub-native analog of 'curl | bash'.\n"
        "1. Pin all 'uses:' to a full 40-char commit SHA, not a tag or branch name.\n"
        "2. Use Dependabot (actions ecosystem) or Renovate to auto-PR SHA updates.\n"
        "3. Audit 'pull_request_target' workflows — they grant write access to fork code.\n"
        "4. Review any action that uses actions/cache — validate cache keys are scoped."
    ),
    "Steganography": (
        "BINARY HYGIENE: Embedded payloads in media files are an advanced persistence technique.\n"
        "1. Remove all binary files from CI/CD workflow directories.\n"
        "2. Run binwalk and stegdetect on any committed .wav/.png/.jpg files.\n"
        "3. Add a CI check that fails if binary blobs appear in CI paths.\n"
        "4. Cross-reference binary hashes against known-malicious samples in VirusTotal."
    ),
    "Ungated Publish": (
        "GATE YOUR PIPELINE: No publish step should run without human review.\n"
        "1. Add environment protection rules in GitHub repo settings.\n"
        "2. Require branch protection with required status checks before publish.\n"
        "3. Use PyPI Trusted Publishers (OIDC) to eliminate token-based auth.\n"
        "4. Implement npm provenance attestations."
    ),
}

# ─────────────────────────────────────────────────────────────────
# DETECTION SIGNATURES  (pattern, description, severity)
# ─────────────────────────────────────────────────────────────────

SECRET_PATTERNS = [
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID", "CRITICAL"),
    (r"(?i)aws_secret_access_key\s*[=:]\s*['\"]?[A-Za-z0-9/+=]{40}", "AWS Secret Key", "CRITICAL"),
    (r"ghp_[a-zA-Z0-9]{36}", "GitHub Personal Access Token", "CRITICAL"),
    (r"ghs_[a-zA-Z0-9]{36}", "GitHub Actions Token", "CRITICAL"),
    (r"pypi-[a-zA-Z0-9_\-]{36,}", "PyPI Token", "CRITICAL"),
    (r"(?i)(npm[_-]?token)\s*[=:]\s*['\"]?[a-zA-Z0-9_\-]{36,}", "NPM Token", "CRITICAL"),
    (r"xox[baprs]-[0-9]{10,}-[a-zA-Z0-9]{20,}", "Slack Token", "CRITICAL"),
    (r"sk_live_[a-zA-Z0-9]{24,}", "Stripe Live Secret Key", "CRITICAL"),
    (r"-----BEGIN\s+(RSA\s+)?PRIVATE KEY-----", "PEM Private Key Blob", "CRITICAL"),
    (r"(?i)(password|passwd|pwd|secret[_-]?key)\s*[=:]\s*['\"][^'\"]{8,}['\"]", "Hardcoded Password/Secret", "HIGH"),
    (r"(?i)(api[_-]?key|apikey|access[_-]?token)\s*[=:]\s*['\"][a-zA-Z0-9_\-]{20,}['\"]", "Hardcoded API Key", "HIGH"),
    (r"(?i)(database[_-]?url|db[_-]?connection)\s*[=:]\s*['\"][^'\"]{12,}['\"]", "Database Connection String", "HIGH"),
    (r"(?i)(private[_-]?key|privatekey)\s*[=:]\s*['\"][^'\"]{16,}['\"]", "Private Key Reference", "HIGH"),
    (r"(?i)(twilio|sendgrid|mailgun)[_-]?(api[_-]?key|auth[_-]?token)\s*[=:]\s*['\"][a-zA-Z0-9]{20,}['\"]", "SaaS Service Key", "HIGH"),
    (r"(?i)(azure[_-]?client[_-]?secret|azure[_-]?tenant[_-]?id)\s*[=:]\s*['\"][^'\"]{8,}['\"]", "Azure Credential", "CRITICAL"),
]

INSTALL_HOOK_PATTERNS = [
    (r'"preinstall"\s*:', "NPM preinstall Hook", "HIGH"),
    (r'"postinstall"\s*:', "NPM postinstall Hook", "HIGH"),
    (r'"prepare"\s*:', "NPM prepare Hook (runs on install)", "MEDIUM"),
    (r'"prepack"\s*:', "NPM prepack Hook", "MEDIUM"),
    (r'cmdclass\s*=\s*\{', "Python Custom cmdclass Override", "HIGH"),
    (r'class\s+\w+\(install\)', "Python install class Override", "HIGH"),
    (r'"install"\s*:\s*"[^"]{10,}"', "NPM install Script Override", "HIGH"),
]

UNGATED_PUBLISH_PATTERNS = [
    (r"(?i)twine\s+upload", "PyPI Upload (Twine)", "HIGH"),
    (r"(?i)npm\s+publish", "NPM Publish", "HIGH"),
    (r"(?i)gem\s+push", "RubyGems Publish", "MEDIUM"),
    (r"(?i)cargo\s+publish", "Cargo (Rust) Publish", "MEDIUM"),
    (r"(?i)docker\s+push", "Docker Image Push", "MEDIUM"),
    (r"(?i)gh\s+release\s+create", "GitHub Release Create", "MEDIUM"),
    (r"(?i)mvn\s+deploy", "Maven Deploy", "MEDIUM"),
]

SUSPICIOUS_CMD_PATTERNS = [
    (r"curl\s+[^\s|]+\s*\|\s*(ba)?sh", "Pipe-to-Shell: curl|bash", "CRITICAL"),
    (r"wget\s+[^\s|]+\s*\|\s*(ba)?sh", "Pipe-to-Shell: wget|bash", "CRITICAL"),
    (r"curl\s+[^\s|]+\s*\|\s*python", "Pipe-to-Shell: curl|python", "CRITICAL"),
    (r"(?i)/dev/tcp/[0-9a-z\.\-]+/[0-9]+", "TCP Reverse Shell (/dev/tcp)", "CRITICAL"),
    (r"(?i)nc\s+(-[^\s]*[el][^\s]*)?\s+[0-9a-z\.\-]+\s+[0-9]+", "Netcat Shell", "CRITICAL"),
    (r"(?i)ssh-keyscan\s+.*>>\s*[~\$].*authorized_keys", "SSH Key Injection", "CRITICAL"),
    (r"(?i)base64\s+(-d|--decode)", "Base64 Decode (encoded payload?)", "HIGH"),
    (r"python\s+-c\s+['\"]", "Python One-Liner Exec", "HIGH"),
    (r"(?i)eval\s*\(\s*(fetch|require|http|curl)", "eval() with Remote Fetch", "CRITICAL"),
    (r"(?i)(crontab\s+-[le]|\* \* \* \* \*)", "Cron Persistence Mechanism", "HIGH"),
    (r"(?i)systemctl\s+enable", "Systemd Persistence", "HIGH"),
    (r"(?i)rm\s+-rf\s+/[a-z]", "Destructive rm -rf", "HIGH"),
    (r"(?i)docker\s+run\s+.*--privileged", "Privileged Docker Run", "HIGH"),
    (r"(?i)(chmod\s+777|chmod\s+\+x\s+[^\s]+\.(sh|py|rb|pl))", "Exec Permission on Script", "MEDIUM"),
]

PERMISSION_PATTERNS = [
    (r"permissions:\s*write-all", "Workflow write-all Permissions", "HIGH"),
    (r"(?ms)permissions:.*?contents:\s*write", "Contents Write Permission", "MEDIUM"),
    (r"(?ms)permissions:.*?actions:\s*write", "Actions Write Permission", "HIGH"),
    (r"(?ms)permissions:.*?id-token:\s*write", "OIDC id-token Write", "HIGH"),
    (r"(?ms)permissions:.*?packages:\s*write", "Package Write Permission", "MEDIUM"),
    (r"persist-credentials:\s*true", "Git Credentials Persisted", "MEDIUM"),
]

SUPPLY_CHAIN_PATTERNS = [
    (r"uses:\s*[^\s@]+@(?![a-f0-9]{40})[^\s\n]+", "Action NOT Pinned to SHA", "HIGH"),
    (r"uses:\s*[^\s@]+@[a-f0-9]{40}", "Action Pinned to SHA (good)", "INFO"),
    (r"pull_request_target:", "pull_request_target (dangerous trigger)", "HIGH"),
    (r"(?i)(sudo\s+apt|sudo\s+yum|sudo\s+apk|brew\s+install)\s+[a-zA-Z]", "Unverified Package Install in CI", "MEDIUM"),
    (r"(?i)(setup-python|actions/setup-node).*version:\s*['\"]?\*", "Wildcard Runtime Version Pin", "MEDIUM"),
    (r"(?i)actions/cache", "Cache Action (poisoning vector)", "LOW"),
]

BINARY_EXTS = {
    ".wav", ".mp3", ".mp4", ".avi", ".mov", ".flac", ".ogg",
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tiff", ".webp",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".dat",
    ".zip", ".tar", ".gz", ".7z", ".rar",
}
SCAN_NAMES = {"Dockerfile", "Makefile", "Jenkinsfile", "Procfile",
              ".env", ".env.example", ".env.sample", ".env.local"}
SCAN_EXTS  = {".yml", ".yaml", ".json", ".toml", ".cfg",
              ".py", ".sh", ".bash", ".rb", ".go", ".tf", ".hcl"}
SKIP_DIRS  = {".git", "node_modules", "__pycache__", ".venv", "venv",
              "dist", "build", ".tox", ".pytest_cache", ".mypy_cache",
              "htmlcov", "eggs", ".eggs", "coverage"}

ENTROPY_THRESHOLD = 7.2   # bits — high entropy = likely encrypted/compressed/payload

# ─────────────────────────────────────────────────────────────────
# DATABASE
# ─────────────────────────────────────────────────────────────────

def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id TEXT UNIQUE, target TEXT, timestamp TEXT,
        files_scanned INTEGER, total_findings INTEGER,
        critical_count INTEGER, high_count INTEGER,
        medium_count INTEGER, low_count INTEGER, ai_brief TEXT
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id TEXT, file_path TEXT, line_number INTEGER,
        category TEXT, finding_type TEXT, severity TEXT, snippet TEXT
    )""")
    conn.commit()
    conn.close()

def db_save(scan_id, target, files_scanned, findings, ai_brief):
    counts = {s: sum(1 for f in findings if f["severity"] == s)
              for s in ("CRITICAL","HIGH","MEDIUM","LOW")}
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("INSERT OR REPLACE INTO scans VALUES (NULL,?,?,?,?,?,?,?,?,?,?)", (
        scan_id, target, datetime.datetime.now().isoformat(),
        files_scanned, len(findings),
        counts["CRITICAL"], counts["HIGH"],
        counts["MEDIUM"], counts["LOW"], ai_brief))
    for f in findings:
        c.execute("INSERT INTO findings VALUES (NULL,?,?,?,?,?,?,?)", (
            scan_id, f.get("file_path",""), f.get("line_number",0),
            f.get("category",""), f.get("finding_type",""),
            f.get("severity","LOW"), f.get("snippet","")))
    conn.commit()
    conn.close()

def db_history(limit=30):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""SELECT scan_id, target, timestamp, total_findings,
                 critical_count, high_count, medium_count, low_count, ai_brief
                 FROM scans ORDER BY id DESC LIMIT ?""", (limit,))
    rows = c.fetchall()
    conn.close()
    return rows

def db_findings_for_scan(scan_id):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT file_path,line_number,category,finding_type,severity,snippet FROM findings WHERE scan_id=?", (scan_id,))
    rows = c.fetchall()
    conn.close()
    return [{"file_path":r[0],"line_number":r[1],"category":r[2],
             "finding_type":r[3],"severity":r[4],"snippet":r[5]} for r in rows]

# ─────────────────────────────────────────────────────────────────
# ENTROPY ANALYSIS
# ─────────────────────────────────────────────────────────────────

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    n = len(data)
    return -sum((v/n) * math.log2(v/n) for v in freq.values())

# ─────────────────────────────────────────────────────────────────
# GITHUB DOWNLOADER
# ─────────────────────────────────────────────────────────────────

def parse_github_url(url):
    """Returns (owner, repo) or raises ValueError."""
    url = url.strip().rstrip("/").rstrip(".git")
    url = url.replace("https://github.com/", "").replace("github.com/", "")
    parts = url.split("/")
    if len(parts) < 2:
        raise ValueError("Cannot parse owner/repo from URL")
    return parts[0], parts[1]

def download_github_repo(owner, repo, token=None, log_cb=None):
    """Downloads repo zip from GitHub API, extracts to temp dir. Returns (scan_dir, tmp_root)."""
    api_url = f"https://api.github.com/repos/{owner}/{repo}/zipball/HEAD"
    req = urllib.request.Request(api_url)
    req.add_header("User-Agent", f"PIPEWATCH/{VERSION}")
    req.add_header("Accept", "application/vnd.github+json")
    if token:
        req.add_header("Authorization", f"token {token}")

    if log_cb:
        log_cb(f"[GitHub] Downloading {owner}/{repo} via API...", "INFO")

    with urllib.request.urlopen(req, timeout=120) as resp:
        raw = resp.read()

    if log_cb:
        log_cb(f"[GitHub] Downloaded {len(raw):,} bytes. Extracting...", "INFO")

    tmp = tempfile.mkdtemp(prefix="pipewatch_gh_")
    zf  = zipfile.ZipFile(io.BytesIO(raw))
    zf.extractall(tmp)

    dirs = [d for d in os.listdir(tmp) if os.path.isdir(os.path.join(tmp, d))]
    scan_root = os.path.join(tmp, dirs[0]) if dirs else tmp
    if log_cb:
        log_cb(f"[GitHub] Extracted to {scan_root}", "SUCCESS")
    return scan_root, tmp

# ─────────────────────────────────────────────────────────────────
# FALSE-POSITIVE SUPPRESSION CONSTANTS
# ─────────────────────────────────────────────────────────────────

# Placeholder / example values that are never real secrets
PLACEHOLDER_VALUES = {
    "your_key_here","your_api_key","your_secret","your_token","your_password",
    "changeme","change_me","change-me","password","secret","example","placeholder",
    "xxxxxxxxxxxx","xxxxxxxx","xxx","yyy","zzz","abc123","test123","dummy",
    "insert_key_here","enter_your_key","<your_key>","<api_key>","<secret>",
    "<token>","<password>","[your_key]","[api_key]","[token]","[secret]",
    "abcdefghijklmnop","1234567890123456","0000000000000000",
    "none","null","n/a","na","undefined","empty","blank","todo","fixme","tbd",
    "my_api_key","my_secret_key","my_token","some_secret","some_key",
    "api_key_here","secret_key_here","token_here","key_here",
    "sk-xxxxxxxxxxxxxxxxxxxx","sk-placeholder","ghp_xxxxxxxxxxxxxxxxxxxx",
}

# Patterns indicating a value is sourced from environment (not hardcoded)
ENV_SOURCE_PATTERNS = [
    r"os\.environ(?:\.get)?\s*[\[\(]",
    r"os\.getenv\s*\(",
    r"process\.env\.",
    r"\$\{\s*(?:env\.|secrets\.|vars\.)?[A-Z_]+\s*\}",
    r"\$\([A-Z_]+\)",
    r"getenv\s*\(",
    r"env\[[\'\"]",
    r"ENV\[[\'\"]",
    r"System\.getenv\s*\(",
    r"config\[[\'\"]",
    r"settings\.",
    r"vault\.",
    r"secrets\.",
]

# Test/example path indicators — reduce severity, never suppress entirely
TEST_PATH_INDICATORS = {
    "/test/", "/tests/", "/spec/", "/specs/", "/__tests__/",
    "/fixtures/", "/fixture/", "/mocks/", "/mock/",
    "/examples/", "/example/", "/demo/", "/demos/",
    "/sample/", "/samples/", "/stub/", "/stubs/",
    "test_", "_test.", ".test.", ".spec.", "_spec.",
    "/testdata/", "/test-data/",
}

# Example/template file names — downgrade severity
EXAMPLE_FILE_NAMES = {
    ".env.example", ".env.sample", ".env.template", ".env.local.example",
    "config.example.yml", "config.sample.yml", "config.example.json",
    "docker-compose.example.yml", "settings.example.py",
}

# Base64 is only suspicious when combined with network/exec context nearby
BASE64_DANGER_CONTEXT = [
    r"curl\s", r"wget\s", r"nc\s", r"/dev/tcp", r"eval\s*\(",
    r"exec\s*\(", r"python\s+-c", r"bash\s+-c", r"sh\s+-c",
    r"\|\s*bash", r"\|\s*sh", r"\|\s*python",
]

# chmod +x is only suspicious on files in specific locations
CHMOD_DANGEROUS_TARGETS = [
    r"/tmp/", r"/var/tmp/", r"\.\/[a-z]+\.(sh|py|rb|pl)\b",
    r"/dev/shm/", r"\$TMPDIR",
]

IGNOREFILE = ".pipewatchignore"


# ─────────────────────────────────────────────────────────────────
# SCANNER ENGINE
# ─────────────────────────────────────────────────────────────────

class PipeWatchScanner:
    def __init__(self, on_log=None, on_finding=None, on_progress=None):
        self.on_log        = on_log      or (lambda m, l: None)
        self.on_finding    = on_finding  or (lambda f: None)
        self.on_progress   = on_progress or (lambda v, m: None)
        self.findings      = []
        self.files_scanned = 0
        self._stop         = False
        self._ignore_pats  = []       # from .pipewatchignore
        self._ci_files     = {}       # path → content, for multi-file correlation
        self._suppressed   = 0        # FP suppression counter
        self._downgraded   = 0        # severity downgrade counter

    def stop(self):
        self._stop = True

    def _log(self, m, l="INFO"):
        self.on_log(m, l)

    def _add(self, f):
        self.findings.append(f)
        self.on_finding(f)

    # ─────────────────────────────────────────────
    # MAIN SCAN ENTRY POINT
    # ─────────────────────────────────────────────

    def scan(self, directory):
        self._log(f"PIPEWATCH {VERSION}  —  Scan initialized", "SUCCESS")
        self._log(f"Target: {directory}", "INFO")
        self._log("─" * 54, "INFO")

        # Load .pipewatchignore if present
        self._load_ignorefile(directory)

        files = self._collect(directory)
        self._log(f"Discovered {len(files)} candidate files", "INFO")
        self._log("─" * 54, "INFO")

        # Pass 1: collect all CI file content for cross-file correlation
        for fp in files:
            rel = os.path.relpath(fp, directory)
            rl  = rel.replace("\\", "/").lower()
            if any(p in rl for p in [".github/workflows", ".gitlab-ci", ".circleci",
                                      "jenkinsfile", ".travis", "azure-pipelines",
                                      ".drone", "bitbucket-pipelines"]):
                try:
                    with open(fp, "r", encoding="utf-8", errors="ignore") as fh:
                        self._ci_files[rel] = fh.read()
                except Exception:
                    pass

        # Pass 2: full scan
        for i, fp in enumerate(files):
            if self._stop:
                break
            self.files_scanned = i + 1
            rel = os.path.relpath(fp, directory)
            self.on_progress(
                int((i + 1) / max(len(files), 1) * 84),
                f"Analyzing: {rel}"
            )
            self._scan_file(fp, directory)
            time.sleep(0.006)

        self.on_progress(86, "File scan complete — post-processing...")

        # Cross-file correlation pass for ungated publishes
        self._correlate_ungated_publishes()

        if self._suppressed:
            self._log(f"[FP Filter]  Suppressed {self._suppressed} false-positive matches", "INFO")
        if self._downgraded:
            self._log(f"[FP Filter]  Downgraded {self._downgraded} findings in test/example paths", "INFO")

        return self.findings

    # ─────────────────────────────────────────────
    # IGNORE FILE
    # ─────────────────────────────────────────────

    def _load_ignorefile(self, directory):
        path = os.path.join(directory, IGNOREFILE)
        if not os.path.exists(path):
            return
        try:
            with open(path, "r", encoding="utf-8") as fh:
                lines = fh.readlines()
            for line in lines:
                line = line.strip()
                if line and not line.startswith("#"):
                    self._ignore_pats.append(line)
            self._log(f"[Ignore]  Loaded {len(self._ignore_pats)} patterns from {IGNOREFILE}", "INFO")
        except Exception:
            pass

    def _is_ignored(self, rel):
        rl = rel.replace("\\", "/")
        for pat in self._ignore_pats:
            if pat.endswith("/"):
                if rl.startswith(pat) or f"/{pat}" in rl:
                    return True
            elif "*" in pat:
                import fnmatch
                if fnmatch.fnmatch(os.path.basename(rl), pat):
                    return True
            else:
                if pat in rl:
                    return True
        return False

    # ─────────────────────────────────────────────
    # FILE COLLECTION
    # ─────────────────────────────────────────────

    def _collect(self, directory):
        out = []
        for root, dirs, files in os.walk(directory):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for fname in files:
                ext = os.path.splitext(fname)[1].lower()
                if fname in SCAN_NAMES or ext in SCAN_EXTS or ext in BINARY_EXTS:
                    out.append(os.path.join(root, fname))
        return out

    # ─────────────────────────────────────────────
    # PATH CLASSIFICATION HELPERS
    # ─────────────────────────────────────────────

    def _is_test_path(self, rel):
        rl = rel.replace("\\", "/").lower()
        return any(ind in rl for ind in TEST_PATH_INDICATORS)

    def _is_example_file(self, name):
        return name.lower() in EXAMPLE_FILE_NAMES

    def _path_severity(self, severity, rel, name):
        """Downgrade severity one level for test/example paths."""
        order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        if self._is_test_path(rel) or self._is_example_file(name):
            idx = order.index(severity) if severity in order else 4
            new_sev = order[min(idx + 1, len(order) - 1)]
            if new_sev != severity:
                self._downgraded += 1
            return new_sev
        return severity

    # ─────────────────────────────────────────────
    # PER-FILE SCAN DISPATCHER
    # ─────────────────────────────────────────────

    def _scan_file(self, fp, base):
        rel  = os.path.relpath(fp, base)
        ext  = os.path.splitext(fp)[1].lower()
        name = os.path.basename(fp).lower()

        if self._is_ignored(rel):
            self._log(f"  [IGNORE] {rel}", "INFO")
            return

        # Binary entropy check
        if ext in BINARY_EXTS:
            self._check_binary(rel, fp, ext)
            return

        try:
            with open(fp, "r", encoding="utf-8", errors="ignore") as fh:
                content = fh.read()
        except Exception:
            return

        lines = content.splitlines()
        rl    = rel.replace("\\", "/").lower()

        is_ci  = any(p in rl for p in [
            ".github/workflows", ".gitlab-ci", ".circleci", "jenkinsfile",
            ".travis", "azure-pipelines", ".drone", "bitbucket-pipelines"
        ])
        is_pkg = name == "package.json"
        is_py  = name in {"setup.py", "setup.cfg", "pyproject.toml"}

        self._log(f"  → {rel}", "SCAN")

        self._match(rel, name, lines, SECRET_PATTERNS,        "Secrets")
        self._match(rel, name, lines, SUSPICIOUS_CMD_PATTERNS,"Suspicious Commands")

        if is_ci:
            self._match(rel, name, lines, PERMISSION_PATTERNS,   "Excessive Permissions")
            self._match(rel, name, lines, SUPPLY_CHAIN_PATTERNS,  "Supply Chain")
            # Ungated publish is handled by cross-file correlation — skip inline

        if is_pkg or is_py:
            self._match(rel, name, lines, INSTALL_HOOK_PATTERNS, "Install Hooks")

        if not is_ci:
            self._match(rel, name, lines, UNGATED_PUBLISH_PATTERNS, "Ungated Publish")
            if not is_pkg and not is_py:
                self._match(rel, name, lines, INSTALL_HOOK_PATTERNS, "Install Hooks")

    # ─────────────────────────────────────────────
    # CORE MATCH ENGINE  (with FP suppression)
    # ─────────────────────────────────────────────

    def _match(self, rel, name, lines, patterns, category):
        seen = set()
        for pattern, desc, severity in patterns:
            for i, line in enumerate(lines, 1):
                try:
                    if not re.search(pattern, line, re.IGNORECASE):
                        continue

                    key = (rel, desc, i)
                    if key in seen:
                        continue

                    # ── FALSE POSITIVE FILTERS ──
                    ctx = self._context(lines, i, window=4)
                    fp_reason = self._fp_check(
                        line, ctx, category, desc, rel, name, lines, i)
                    if fp_reason:
                        self._suppressed += 1
                        self._log(f"    [SKIP] {desc} @ {i} — {fp_reason}", "INFO")
                        continue

                    seen.add(key)

                    # Downgrade severity for test/example paths
                    eff_sev = self._path_severity(severity, rel, name)

                    snippet = self._redact(line.strip()[:130], eff_sev, category)
                    suffix  = "  [test path — downgraded]" if eff_sev != severity else ""
                    self._log(f"    [{eff_sev[:4]}] {desc} @ line {i}{suffix}", eff_sev)
                    self._add({
                        "file_path":    rel,
                        "line_number":  i,
                        "category":     category,
                        "finding_type": desc,
                        "severity":     eff_sev,
                        "snippet":      snippet,
                    })

                except re.error:
                    pass

    def _context(self, lines, lineno, window=4):
        """Return window lines above and below as a single string."""
        start = max(0, lineno - 1 - window)
        end   = min(len(lines), lineno - 1 + window + 1)
        return "\n".join(lines[start:end])

    # ─────────────────────────────────────────────
    # FALSE-POSITIVE DECISION ENGINE
    # ─────────────────────────────────────────────

    def _fp_check(self, line, ctx, category, desc, rel, name, lines, lineno):
        """
        Returns a reason string if this match is a false positive, else None.
        Checks are ordered cheapest-first.
        """
        stripped = line.strip()

        # 1. Pure comment lines
        if self._is_comment(stripped):
            return "commented-out line"

        # 2. Secret-specific checks
        if category == "Secrets":
            return self._fp_secret(line, ctx, rel, name)

        # 3. Suspicious command — context-aware suppression
        if category == "Suspicious Commands":
            return self._fp_command(line, ctx, stripped, desc)

        # 4. Install hook — only flag if value contains actual execution
        if category == "Install Hooks":
            return self._fp_install_hook(line, desc)

        return None

    def _is_comment(self, stripped):
        """True if line is purely a comment in common languages."""
        return bool(re.match(
            r"^(#|//|\*|<!--|--\s|;|'|rem\s)",
            stripped, re.IGNORECASE
        ))

    def _fp_secret(self, line, ctx, rel, name):
        """False-positive checks specific to secret patterns."""

        # 1. Value is sourced from environment — not hardcoded
        for ep in ENV_SOURCE_PATTERNS:
            if re.search(ep, line, re.IGNORECASE) or re.search(ep, ctx, re.IGNORECASE):
                return "value sourced from environment variable"

        # 2. Extract the value portion and check it
        value = self._extract_value(line)
        if value:
            # Placeholder / template value
            if value.lower() in PLACEHOLDER_VALUES:
                return f"placeholder value: '{value}'"
            if re.match(
                r"^(your[_-]|my[_-]|example[_-]|test[_-]|dummy[_-]|fake[_-]|"
                r"sample[_-]|insert[_-]|enter[_-]|<|>|\[|\]|xxx|yyy|zzz)",
                value, re.IGNORECASE
            ):
                return f"template placeholder value"

            # Low entropy value — not a real secret (real secrets are random)
            if len(value) >= 8:
                ent = shannon_entropy(value.encode())
                if ent < 2.8:
                    return f"value entropy too low ({ent:.1f} bits) — likely not a real secret"

        # 3. Example/template file — keep but downgrade (handled in path_severity)
        # Don't suppress, just let it through at lower severity.

        # 4. Doc / markdown context
        rl = rel.replace("\\", "/").lower()
        if any(rl.endswith(ext) for ext in [".md", ".rst", ".txt", ".adoc"]):
            return "documentation file"

        # 5. Inline test assertion or mock
        if re.search(
            r"(assert|expect|should|mock|stub|fake|fixture|test_data|sample_data)",
            ctx, re.IGNORECASE
        ):
            if self._is_test_path(rel):
                return "test assertion / mock data in test path"

        return None

    def _extract_value(self, line):
        """
        Try to pull the actual value from an assignment like:
          KEY = "value"  or  KEY: value  or  KEY=value
        Returns the value string, or None if not extractable.
        """
        m = re.search(
            r"""[=:]\s*['\"]?([A-Za-z0-9_/+\-\.@~!$%^&*()]{6,})['\"]?\s*$""",
            line.strip()
        )
        return m.group(1).strip("'\"") if m else None

    def _fp_command(self, line, ctx, stripped, desc):
        """Context-aware suppression for suspicious command patterns."""

        # base64 --decode is only suspicious with network/exec in same context block
        if "base64" in desc.lower() or "base64" in line.lower():
            has_danger = any(
                re.search(p, ctx, re.IGNORECASE) for p in BASE64_DANGER_CONTEXT
            )
            if not has_danger:
                return "base64 decode without surrounding network/exec context"

        # chmod +x — only flag dangerous targets, not standard build scripts
        if "chmod" in desc.lower() or "chmod" in line.lower():
            has_dangerous_target = any(
                re.search(p, line, re.IGNORECASE) for p in CHMOD_DANGEROUS_TARGETS
            )
            if not has_dangerous_target:
                return "chmod +x on standard build artifact (not a dangerous path)"

        # echo / printf piped to base64 — encoding outbound, not decoding payload
        if re.search(r"echo\s+.*\|\s*base64", line, re.IGNORECASE):
            return "base64 encoding (outbound data), not decoding"

        # git config identity in CI is often required for commit steps
        if "git config" in line.lower() and "user." in line.lower():
            # Only flag if not a standard CI bot config
            if re.search(r"(github-actions|ci-bot|noreply\.github\.com)", line, re.IGNORECASE):
                return "standard GitHub Actions bot identity config"

        return None

    def _fp_install_hook(self, line, desc):
        """Only flag install hooks that actually run something substantive."""
        # "prepare": "husky install" and similar are benign standard patterns
        benign_hooks = [
            r'"prepare"\s*:\s*"husky(\s+install)?"',
            r'"prepare"\s*:\s*"is-ci\s+\|\|',
            r'"prepare"\s*:\s*"npm\s+run\s+build"',
            r'"postinstall"\s*:\s*"patch-package"',
            r'"postinstall"\s*:\s*"node\s+\.',
            r'"preinstall"\s*:\s*"npx\s+only-allow',
        ]
        for bp in benign_hooks:
            if re.search(bp, line, re.IGNORECASE):
                return f"known-benign install hook pattern"
        return None

    # ─────────────────────────────────────────────
    # REDACTION
    # ─────────────────────────────────────────────

    def _redact(self, text, severity, category):
        if severity in ("CRITICAL", "HIGH") and category == "Secrets":
            text = re.sub(
                r"([=:\s]['\"]?)([A-Za-z0-9_/+\-]{12,})(['\"]?)",
                r"\1[REDACTED]\3", text
            )
        return text

    # ─────────────────────────────────────────────
    # BINARY / ENTROPY CHECK
    # ─────────────────────────────────────────────

    def _check_binary(self, rel, fp, ext):
        try:
            size = os.path.getsize(fp)
            with open(fp, "rb") as fh:
                sample = fh.read(min(65536, size))
            entropy = shannon_entropy(sample)
        except Exception:
            return

        rl       = rel.replace("\\", "/").lower()
        in_ci    = any(p in rl for p in [
            ".github", "workflow", "ci/", "scripts/", "bin/", "hooks/"])
        high_ent = entropy >= ENTROPY_THRESHOLD

        # Skip known-compressed formats — they legitimately have high entropy
        always_high = {".zip", ".gz", ".tar", ".7z", ".rar", ".br", ".zst"}
        if ext in always_high:
            return

        if in_ci or high_ent:
            sev  = "CRITICAL" if (in_ci and high_ent) else ("HIGH" if in_ci else "MEDIUM")
            note = []
            if in_ci:    note.append("binary in CI path")
            if high_ent: note.append(f"entropy={entropy:.2f} bits — potential payload")
            desc  = f"Suspicious binary ({ext}): {', '.join(note)}"
            snip  = f"{rel} | {size:,} bytes | entropy {entropy:.2f}/8.0 bits"
            self._log(f"    [{sev}] {desc}", sev)
            self._add({
                "file_path":    rel,
                "line_number":  0,
                "category":     "Steganography",
                "finding_type": desc,
                "severity":     sev,
                "snippet":      snip,
            })

    # ─────────────────────────────────────────────
    # CROSS-FILE CI CORRELATION
    # ─────────────────────────────────────────────

    def _correlate_ungated_publishes(self):
        """
        Look across ALL CI files together.
        Only flag ungated publish if no CI file in the repo has an environment
        gate or branch protection covering publish steps.
        """
        if not self._ci_files:
            return

        publish_files = []   # CI files that contain publish commands
        gated_files   = []   # CI files that have environment gates
        branch_files  = []   # CI files that have branch guards

        for rel, content in self._ci_files.items():
            lines = content.splitlines()
            has_pub = any(
                re.search(r"(?i)(npm\s+publish|twine\s+upload|cargo\s+publish|"
                          r"gem\s+push|docker\s+push|mvn\s+deploy)", l)
                for l in lines
            )
            has_env = any(
                re.search(r"(?i)^\s*environment\s*:", l) for l in lines)
            has_br  = any(
                re.search(r"(?i)(github\.ref\s*==.*main|refs/heads/main|"
                          r"branches:\s*\[.*main|if:.*startsWith.*refs/tags)", l)
                for l in lines
            )

            if has_pub:
                publish_files.append(rel)
            if has_env:
                gated_files.append(rel)
            if has_br:
                branch_files.append(rel)

        if not publish_files:
            return

        # A gate in ANY CI file covers the repo-level risk
        repo_has_gate   = bool(gated_files)
        repo_has_branch = bool(branch_files)

        if not repo_has_gate and not repo_has_branch:
            for rel in publish_files:
                self._log(
                    f"    [HIGH] {rel}: publish step with no environment gate "
                    f"across any CI file", "HIGH")
                self._add({
                    "file_path":    rel,
                    "line_number":  0,
                    "category":     "Ungated Publish",
                    "finding_type": "Publish Without Environment Protection Gate",
                    "severity":     "HIGH",
                    "snippet":      "No 'environment:' block or branch guard found "
                                    "in any workflow file",
                })

# ─────────────────────────────────────────────────────────────────
# AI TRIAGE
# ─────────────────────────────────────────────────────────────────

def ai_triage(findings, target):
    if not openai.api_key:
        return "AI triage unavailable — paste your OpenAI API key in the Credentials section above."

    crits = [f for f in findings if f["severity"] == "CRITICAL"]
    highs = [f for f in findings if f["severity"] == "HIGH"]

    # Clean scan — still generate a brief confirming clean status
    if not findings:
        prompt = f"""You are a senior supply chain security analyst.
A CI/CD pipeline scan of '{target}' completed with ZERO findings.
Write a brief 3-sentence clean-bill-of-health confirmation noting:
- No secrets, install hooks, ungated publishes, suspicious commands, or supply chain issues detected.
- Recommend ongoing vigilance practices (secret scanning, pinned actions, etc).
- Keep it factual, professional, under 80 words.
Start with: EXECUTIVE SUMMARY"""
        try:
            r = openai.ChatCompletion.create(
                model="gpt-4.1-nano",
                messages=[{"role": "user", "content": prompt}],
                temperature=0.2, max_tokens=200)
            return "✓  CLEAN SCAN\n\n" + r["choices"][0]["message"]["content"]
        except Exception as e:
            return f"✓  No findings detected — repository appears clean.\n\nAI summary error: {e}"

    payload = {
        "target": target, "total": len(findings),
        "critical": len(crits), "high": len(highs),
        "categories": list(set(f["category"] for f in findings)),
        "top_critical": [{"type": f["finding_type"], "file": f["file_path"],
                          "snippet": f["snippet"]} for f in crits[:6]],
        "top_high":     [{"type": f["finding_type"], "file": f["file_path"],
                          "snippet": f["snippet"]} for f in highs[:6]],
    }
    prompt = f"""You are a senior supply chain security analyst at an elite threat intelligence firm.
Analyze these CI/CD pipeline scan results and produce a precise, tactical threat brief.

SCAN DATA:
{json.dumps(payload, indent=2)}

Format EXACTLY as:

EXECUTIVE SUMMARY
[2-3 sentences. Direct. No fluff.]

TOP ATTACK VECTORS
[2-4 most dangerous vectors, one line each with real-world exploit context]

IMMEDIATE ACTIONS — PRIORITY ORDER
1. [Most urgent]
2. [Second]
3. [Third]

SUPPLY CHAIN RISK SCORE: X/10
[One sentence justification]

THREAT ACTOR TTP ALIGNMENT
[Which known threat groups use these TTPs — LAPSUS$, TeamTNT, SolarWinds-style, etc.]"""
    try:
        r = openai.ChatCompletion.create(
            model="gpt-4.1-nano",
            messages=[{"role": "user", "content": prompt}],
            temperature=0.25, max_tokens=750)
        return r["choices"][0]["message"]["content"]
    except Exception as e:
        return f"AI error: {e}"

# ─────────────────────────────────────────────────────────────────
# SARIF EXPORT
# ─────────────────────────────────────────────────────────────────

def build_sarif(scan_id, target, findings):
    """Builds a SARIF 2.1.0 document compatible with GitHub Advanced Security."""
    rules_seen = {}
    results    = []

    for f in findings:
        rule_id = re.sub(r"[^a-zA-Z0-9]", "", f["finding_type"])[:32]
        if rule_id not in rules_seen:
            rules_seen[rule_id] = {
                "id": rule_id,
                "name": f["finding_type"],
                "shortDescription": {"text": f["finding_type"]},
                "fullDescription":  {"text": f.get("snippet","")},
                "defaultConfiguration": {
                    "level": {
                        "CRITICAL": "error", "HIGH": "error",
                        "MEDIUM":   "warning", "LOW": "note",
                    }.get(f["severity"], "note")
                },
                "properties": {"tags": [f["category"]], "security-severity": {
                    "CRITICAL":"9.8","HIGH":"7.5","MEDIUM":"4.5","LOW":"2.0","INFO":"0.5"
                }.get(f["severity"],"0.5")},
            }

        fp   = f.get("file_path","")
        line = f.get("line_number",1) or 1
        results.append({
            "ruleId":  rule_id,
            "level": {"CRITICAL":"error","HIGH":"error","MEDIUM":"warning","LOW":"note"}.get(f["severity"],"note"),
            "message": {"text": f"{f['finding_type']}: {f.get('snippet','')}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": fp.replace("\\","/")},
                "region": {"startLine": line}
            }}],
            "properties": {"severity": f["severity"], "category": f["category"]},
        })

    doc = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name":    "PIPEWATCH",
                    "version": VERSION,
                    "informationUri": "https://github.com/neatlabs-ai/pipewatch",
                    "rules":   list(rules_seen.values()),
                }
            },
            "results":   results,
            "invocations": [{"executionSuccessful": True,
                             "endTimeUtc": datetime.datetime.utcnow().isoformat()+"Z"}],
            "properties": {"scan_id": scan_id, "target": target},
        }]
    }
    return json.dumps(doc, indent=2)

# ─────────────────────────────────────────────────────────────────
# HTML REPORT
# ─────────────────────────────────────────────────────────────────

def build_html(scan_id, target, findings, ai_brief, files_scanned):
    sc = {"CRITICAL":"#ff2244","HIGH":"#ff6b00","MEDIUM":"#ffd000","LOW":"#00aaff","INFO":"#4a5568"}
    sf = sorted(findings, key=lambda x: SEVERITY_ORDER.get(x["severity"],5))

    rows = ""
    for i, f in enumerate(sf):
        bg = "#131920" if i%2==0 else "#0d1117"
        col = sc.get(f["severity"],"#4a5568")
        rem = REMEDIATION.get(f["category"],"Consult your security team.")
        rows += f"""<tr style="background:{bg}" onclick="this.nextElementSibling.style.display=this.nextElementSibling.style.display=='none'?'table-row':'none'" class="findrow">
          <td><span style="background:{col};color:#000;font-weight:700;padding:2px 8px;border-radius:3px;font-size:10px;letter-spacing:1px;font-family:monospace">{f['severity']}</span></td>
          <td style="color:#5a8dee">{f['category']}</td>
          <td style="color:#d0dae8">{f['finding_type']}</td>
          <td style="color:#4a90d9;font-family:monospace;font-size:11px">{f['file_path']}:{f['line_number']}</td>
          <td style="color:#8899aa;font-family:monospace;font-size:11px;max-width:240px;word-break:break-all">{f['snippet']}</td>
        </tr>
        <tr style="display:none;background:#0a1020">
          <td colspan="5" style="padding:12px 20px;color:#8899aa;font-size:12px;font-family:monospace;border-left:3px solid {col}">
            <strong style="color:#00ff88">REMEDIATION:</strong><br>{rem.replace(chr(10),'<br>')}
          </td>
        </tr>"""

    counts = {s: sum(1 for f in findings if f["severity"]==s) for s in ("CRITICAL","HIGH","MEDIUM","LOW")}
    ai_html = ai_brief.replace("\n","<br>") if ai_brief else "AI analysis not available."

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>PIPEWATCH {VERSION} — {scan_id}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&family=Inter:wght@300;400;500;600;700&display=swap');
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{background:#080b10;color:#d0dae8;font-family:'Inter',sans-serif}}
  .header{{background:linear-gradient(135deg,#0d1117,#0a1628);border-bottom:2px solid #00ff88;padding:36px 48px;display:flex;justify-content:space-between;align-items:center}}
  .logo{{font-family:'JetBrains Mono',monospace;font-size:26px;color:#00ff88;letter-spacing:5px;font-weight:700}}
  .logo-sub{{color:#4a5568;font-size:12px;margin-top:6px;letter-spacing:1px}}
  .meta{{text-align:right;color:#4a5568;font-size:12px;font-family:'JetBrains Mono',monospace;line-height:1.8}}
  .stats{{display:grid;grid-template-columns:repeat(5,1fr);border-bottom:1px solid #1e2a3a}}
  .stat{{padding:28px 24px;text-align:center;border-right:1px solid #1e2a3a;background:#0d1117}}
  .stat:last-child{{border-right:none}}
  .stat-n{{font-family:'JetBrains Mono',monospace;font-size:40px;font-weight:700;line-height:1}}
  .stat-l{{font-size:10px;color:#4a5568;text-transform:uppercase;letter-spacing:2px;margin-top:8px}}
  .section{{padding:32px 48px}}
  .stitle{{font-family:'JetBrains Mono',monospace;font-size:12px;color:#00ff88;text-transform:uppercase;letter-spacing:3px;border-left:3px solid #00ff88;padding-left:12px;margin-bottom:20px}}
  .ai-box{{background:#0d1117;border:1px solid #1e2a3a;border-left:3px solid #00ff88;border-radius:6px;padding:24px 28px;font-family:'JetBrains Mono',monospace;font-size:12px;line-height:1.8;color:#8899aa;white-space:pre-wrap}}
  table{{width:100%;border-collapse:collapse;font-size:13px}}
  th{{background:#0d1117;color:#4a5568;text-transform:uppercase;font-size:10px;letter-spacing:2px;padding:12px 16px;text-align:left;border-bottom:1px solid #1e2a3a;font-family:'JetBrains Mono',monospace}}
  td{{padding:10px 16px;border-bottom:1px solid #131920;vertical-align:top}}
  .findrow{{cursor:pointer}}.findrow:hover td{{background:#161d27!important}}
  .bar{{height:3px;background:#00ff88}}
  .footer{{text-align:center;padding:32px;color:#1e2a3a;font-size:11px;border-top:1px solid #131920;font-family:'JetBrains Mono',monospace;letter-spacing:1px}}
  .hint{{text-align:right;color:#4a5568;font-size:11px;padding:8px 48px;font-style:italic}}
</style>
</head>
<body>
<div class="header">
  <div>
    <div class="logo">⬡ PIPEWATCH</div>
    <div class="logo-sub">CI/CD SUPPLY CHAIN AUDITOR  ·  {VERSION}  ·  NEATLABS  ·  Security 360, LLC</div>
  </div>
  <div class="meta">SCAN ID: {scan_id}<br>TARGET: {target}<br>{datetime.datetime.now().strftime("%Y-%m-%d  %H:%M:%S")}<br>{files_scanned} files analyzed</div>
</div>
<div class="bar"></div>
<div class="stats">
  <div class="stat"><div class="stat-n" style="color:#00ff88">{len(findings)}</div><div class="stat-l">Total</div></div>
  <div class="stat"><div class="stat-n" style="color:#ff2244">{counts['CRITICAL']}</div><div class="stat-l">Critical</div></div>
  <div class="stat"><div class="stat-n" style="color:#ff6b00">{counts['HIGH']}</div><div class="stat-l">High</div></div>
  <div class="stat"><div class="stat-n" style="color:#ffd000">{counts['MEDIUM']}</div><div class="stat-l">Medium</div></div>
  <div class="stat"><div class="stat-n" style="color:#00aaff">{counts['LOW']}</div><div class="stat-l">Low</div></div>
</div>
<div class="section">
  <div class="stitle">▸  AI Threat Intelligence Brief</div>
  <div class="ai-box">{ai_html}</div>
</div>
<div class="hint">↓ Click any finding row to expand remediation guidance</div>
<div class="section">
  <div class="stitle">▸  Findings ({len(findings)})</div>
  <table>
    <thead><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Location</th><th>Snippet</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</div>
<div class="footer">PIPEWATCH {VERSION}  ·  NEATLABS / Security 360, LLC (SDVOSB)  ·  MIT License  ·  github.com/neatlabs-ai/pipewatch<br>Confidential — authorized security personnel only.</div>
</body></html>"""

# ─────────────────────────────────────────────────────────────────
# APPLICATION
# ─────────────────────────────────────────────────────────────────


# ─────────────────────────────────────────────────────────────────
# PIPEWATCH v3.0  —  Enterprise UI
# ─────────────────────────────────────────────────────────────────

# Updated theme system — refined, enterprise-grade
DARK = {
    "mode":       "dark",
    "bg":         "#0e1117",       # main background
    "bg_sidebar": "#161b22",       # sidebar
    "bg_panel":   "#161b22",       # panels
    "bg_card":    "#1c2230",       # cards
    "bg_input":   "#1c2230",       # inputs
    "bg_hover":   "#21283a",       # hover state
    "bg_active":  "#243040",       # active/selected
    "accent":     "#3fb950",       # green accent (NEATLABS brand)
    "accent_dim": "#2ea043",
    "accent_glow":"#1a3a25",       # subtle glow bg
    "blue":       "#58a6ff",       # links / info
    "critical":   "#f85149",
    "crit_bg":    "#3d1a1a",
    "high":       "#e3b341",
    "high_bg":    "#3d2e0a",
    "medium":     "#d29922",
    "med_bg":     "#2e2510",
    "low":        "#58a6ff",
    "low_bg":     "#0f2040",
    "info":       "#8b949e",
    "text":       "#e6edf3",       # primary text
    "text_sec":   "#8b949e",       # secondary text
    "text_dim":   "#484f58",       # very dim
    "border":     "#30363d",
    "border_hi":  "#3d444d",
    "success":    "#3fb950",
    "font_ui":    "Segoe UI",      # clean UI font
    "font_mono":  "Consolas",      # code/paths only
}

LIGHT = {
    "mode":       "light",
    "bg":         "#f6f8fa",
    "bg_sidebar": "#ffffff",
    "bg_panel":   "#ffffff",
    "bg_card":    "#f6f8fa",
    "bg_input":   "#ffffff",
    "bg_hover":   "#eaeef2",
    "bg_active":  "#dde4ed",
    "accent":     "#1a7f37",
    "accent_dim": "#116329",
    "accent_glow":"#dafbe1",
    "blue":       "#0969da",
    "critical":   "#cf222e",
    "crit_bg":    "#ffebe9",
    "high":       "#9a6700",
    "high_bg":    "#fff8c5",
    "medium":     "#7d4e00",
    "med_bg":     "#fef9e7",
    "low":        "#0969da",
    "low_bg":     "#ddf4ff",
    "info":       "#57606a",
    "text":       "#1f2328",
    "text_sec":   "#57606a",
    "text_dim":   "#afb8c1",
    "border":     "#d0d7de",
    "border_hi":  "#8c959f",
    "success":    "#1a7f37",
    "font_ui":    "Segoe UI",
    "font_mono":  "Consolas",
}

C = dict(DARK)

SEV_COLOR = lambda s: {
    "CRITICAL": C["critical"], "HIGH": C["high"],
    "MEDIUM":   C["medium"],   "LOW":  C["low"],
    "INFO":     C["info"],
}.get(s, C["info"])

SEV_BG = lambda s: {
    "CRITICAL": C["crit_bg"], "HIGH": C["high_bg"],
    "MEDIUM":   C["med_bg"],  "LOW":  C["low_bg"],
    "INFO":     C["bg_card"],
}.get(s, C["bg_card"])

NAV_ITEMS = [
    ("⬡", "SCAN",        "scan"),
    ("◈", "FINDINGS",    "findings"),
    ("◉", "HISTORY",     "history"),
    ("◎", "REMEDIATION", "remediation"),
    ("◇", "ABOUT",       "about"),
]


class PipeWatchApp(ctk.CTk):

    # ─────────────────────────────────────────────
    # INIT
    # ─────────────────────────────────────────────

    def __init__(self):
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")

        self.title("PIPEWATCH  v3.0  —  CI/CD Supply Chain Auditor  |  NEATLABS  ·  Security 360, LLC")
        self.geometry("1640x960")
        self.minsize(1300, 800)
        self.configure(fg_color=C["bg"])

        init_db()

        self._scanner     = None
        self._scan_thread = None
        self._scanning    = False
        self._findings    = []
        self._scan_id     = None
        self._ai_brief    = ""
        self._filter      = "ALL"
        self._anim        = 0
        self._tmp_dir     = None
        self._page        = "scan"
        self._theme_name  = "dark"
        self._hist_sel    = None

        self._build()
        self._tick_pulse()
        self._tick_clock()

    # ─────────────────────────────────────────────
    # TOP-LEVEL LAYOUT
    # ─────────────────────────────────────────────

    def _build(self):
        self._main = tk.Frame(self, bg=C["bg"])
        self._main.pack(fill="both", expand=True)

        self._build_topbar()
        self._build_body()
        self._build_statusbar()

    def _build_body(self):
        body = tk.Frame(self._main, bg=C["bg"])
        body.pack(fill="both", expand=True)

        self._build_sidebar(body)

        self._content = tk.Frame(body, bg=C["bg"])
        self._content.pack(side="left", fill="both", expand=True)

        # Page frames
        self._pages = {}
        for key in ("scan", "findings", "history", "remediation", "about"):
            f = tk.Frame(self._content, bg=C["bg"])
            self._pages[key] = f

        self._build_page_scan()
        self._build_page_findings()
        self._build_page_history()
        self._build_page_remediation()
        self._build_page_about()

        self._show_page("scan")

    # ─────────────────────────────────────────────
    # TOPBAR
    # ─────────────────────────────────────────────

    def _build_topbar(self):
        bar = tk.Frame(self._main, bg=C["bg_panel"], height=62)
        bar.pack(fill="x")
        bar.pack_propagate(False)

        # Left: logo
        logo_f = tk.Frame(bar, bg=C["bg_panel"])
        logo_f.pack(side="left", padx=0)

        # Green accent strip on left edge of topbar
        tk.Frame(logo_f, bg=C["accent"], width=4).pack(side="left", fill="y")

        inner_logo = tk.Frame(logo_f, bg=C["bg_panel"])
        inner_logo.pack(side="left", padx=(16, 32))

        self._logo_lbl = tk.Label(inner_logo,
            text="PIPEWATCH",
            bg=C["bg_panel"], fg=C["accent"],
            font=(C["font_ui"], 20, "bold"))
        self._logo_lbl.pack(side="left")

        tk.Label(inner_logo,
            text="  v3.0",
            bg=C["bg_panel"], fg=C["text_dim"],
            font=(C["font_mono"], 11)).pack(side="left", pady=(4,0))

        # Separator
        tk.Frame(bar, bg=C["border"], width=1).pack(side="left", fill="y", pady=10)

        # Center: quick scan bar
        scan_zone = tk.Frame(bar, bg=C["bg_panel"])
        scan_zone.pack(side="left", fill="x", expand=True, padx=24)

        self._target_var = tk.StringVar()
        self._target_entry = ctk.CTkEntry(
            scan_zone,
            textvariable=self._target_var,
            placeholder_text="  Path to repository  or  https://github.com/owner/repo",
            font=(C["font_ui"], 14),
            fg_color=C["bg_card"],
            border_color=C["border_hi"],
            border_width=1,
            text_color=C["text"],
            placeholder_text_color=C["text_dim"],
            height=38,
            corner_radius=6,
        )
        self._target_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))
        self._target_entry.bind("<Return>", lambda e: self._start_scan())

        self._scan_btn = ctk.CTkButton(
            scan_zone,
            text="  ▶   SCAN",
            font=(C["font_ui"], 14, "bold"),
            fg_color=C["accent"],
            hover_color=C["accent_dim"],
            text_color="#ffffff",
            height=38, width=110,
            corner_radius=6,
            command=self._start_scan,
        )
        self._scan_btn.pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            scan_zone,
            text="⊕",
            font=(C["font_ui"], 18),
            fg_color=C["bg_card"],
            border_width=1,
            border_color=C["border"],
            text_color=C["text_sec"],
            hover_color=C["bg_hover"],
            height=38, width=38,
            corner_radius=6,
            command=self._browse,
        ).pack(side="left")

        # Right: status cluster + theme
        right_f = tk.Frame(bar, bg=C["bg_panel"])
        right_f.pack(side="right", padx=20)

        # Abort button
        self._abort_btn = ctk.CTkButton(
            right_f,
            text="■  STOP",
            font=(C["font_ui"], 12, "bold"),
            fg_color="transparent",
            border_width=1,
            border_color=C["critical"],
            text_color=C["critical"],
            hover_color=C["crit_bg"],
            height=34, width=88,
            corner_radius=6,
            command=self._abort_scan,
            state="disabled",
        )
        self._abort_btn.pack(side="right", padx=(8, 0))

        # Theme toggle
        self._theme_btn = ctk.CTkButton(
            right_f,
            text="◐  Light",
            font=(C["font_ui"], 12),
            fg_color="transparent",
            border_width=1,
            border_color=C["border_hi"],
            text_color=C["text_sec"],
            hover_color=C["bg_hover"],
            height=34, width=88,
            corner_radius=6,
            command=self._toggle_theme,
        )
        self._theme_btn.pack(side="right", padx=(0, 12))

        # Pulse + status
        status_f = tk.Frame(right_f, bg=C["bg_panel"])
        status_f.pack(side="right", padx=(0, 16))

        self._pulse_cv = tk.Canvas(status_f, width=10, height=10,
                                    bg=C["bg_panel"], highlightthickness=0)
        self._pulse_cv.pack(side="left", padx=(0, 6))
        self._pulse_dot = self._pulse_cv.create_oval(1,1,9,9,
                            fill=C["accent"], outline="")

        self._status_lbl = tk.Label(status_f, text="READY",
                                     bg=C["bg_panel"], fg=C["text_sec"],
                                     font=(C["font_ui"], 13))
        self._status_lbl.pack(side="left")

        # Clock
        self._clock_lbl = tk.Label(right_f, text="",
                                    bg=C["bg_panel"], fg=C["text_dim"],
                                    font=(C["font_mono"], 11))
        self._clock_lbl.pack(side="right", padx=(0, 16))

        # Progress bar under topbar
        self._prog_var = tk.DoubleVar(value=0)
        self._prog_bar = ctk.CTkProgressBar(
            self._main,
            variable=self._prog_var,
            fg_color=C["bg_panel"],
            progress_color=C["accent"],
            height=3,
            corner_radius=0,
        )
        self._prog_bar.pack(fill="x")

    # ─────────────────────────────────────────────
    # SIDEBAR
    # ─────────────────────────────────────────────

    def _build_sidebar(self, parent):
        self._sidebar = tk.Frame(parent, bg=C["bg_sidebar"], width=190)
        self._sidebar.pack(side="left", fill="y")
        self._sidebar.pack_propagate(False)

        # Right border on sidebar
        tk.Frame(self._sidebar, bg=C["border"], width=1).pack(side="right", fill="y")

        nav_wrap = tk.Frame(self._sidebar, bg=C["bg_sidebar"])
        nav_wrap.pack(side="left", fill="both", expand=True, padx=0)

        tk.Frame(nav_wrap, bg=C["bg_sidebar"], height=12).pack()

        self._nav_btns = {}
        for icon, label, key in NAV_ITEMS:
            btn_f = tk.Frame(nav_wrap, bg=C["bg_sidebar"], cursor="hand2")
            btn_f.pack(fill="x", padx=10, pady=2)

            # Active indicator bar
            ind = tk.Frame(btn_f, width=3, bg=C["bg_sidebar"])
            ind.pack(side="left", fill="y", padx=(0, 0))

            inner = tk.Frame(btn_f, bg=C["bg_sidebar"], pady=10, padx=14)
            inner.pack(side="left", fill="x", expand=True)

            ico_lbl = tk.Label(inner, text=icon, bg=C["bg_sidebar"],
                                fg=C["text_dim"],
                                font=(C["font_ui"], 14))
            ico_lbl.pack(side="left", padx=(0, 10))

            lbl = tk.Label(inner, text=label, bg=C["bg_sidebar"],
                            fg=C["text_sec"],
                            font=(C["font_ui"], 14, "bold"),
                            anchor="w")
            lbl.pack(side="left", fill="x", expand=True)

            self._nav_btns[key] = {
                "frame": btn_f, "inner": inner,
                "ind": ind, "lbl": lbl, "ico": ico_lbl,
            }

            for w in (btn_f, inner, ico_lbl, lbl):
                w.bind("<Button-1>", lambda e, k=key: self._show_page(k))
                w.bind("<Enter>",    lambda e, k=key: self._nav_hover(k, True))
                w.bind("<Leave>",    lambda e, k=key: self._nav_hover(k, False))

        # Bottom: scan counts mini summary
        tk.Frame(nav_wrap, bg=C["border"], height=1).pack(fill="x", padx=10, pady=(20,12))

        self._side_stats = {}
        stats_data = [
            ("CRITICAL", "critical"), ("HIGH", "high"),
            ("MEDIUM",   "medium"),   ("LOW",  "low"),
        ]
        for label, key in stats_data:
            row = tk.Frame(nav_wrap, bg=C["bg_sidebar"])
            row.pack(fill="x", padx=18, pady=3)

            tk.Label(row, text=label, bg=C["bg_sidebar"],
                      fg=C["text_dim"],
                      font=(C["font_ui"], 11)).pack(side="left")

            n = tk.Label(row, text="—", bg=C["bg_sidebar"],
                          fg=C[key],
                          font=(C["font_ui"], 13, "bold"))
            n.pack(side="right")
            self._side_stats[label] = n

        tk.Frame(nav_wrap, bg=C["border"], height=1).pack(fill="x", padx=10, pady=(12,8))

        # Files scanned
        self._side_files_lbl = tk.Label(nav_wrap, text="Files scanned: —",
                                         bg=C["bg_sidebar"], fg=C["text_dim"],
                                         font=(C["font_ui"], 11),
                                         anchor="w")
        self._side_files_lbl.pack(fill="x", padx=18, pady=(0, 4))

        self._side_scan_id_lbl = tk.Label(nav_wrap, text="",
                                           bg=C["bg_sidebar"], fg=C["text_dim"],
                                           font=(C["font_mono"], 9),
                                           anchor="w")
        self._side_scan_id_lbl.pack(fill="x", padx=18)

    def _nav_hover(self, key, entering):
        info = self._nav_btns[key]
        is_active = (self._page == key)
        if is_active: return
        bg = C["bg_hover"] if entering else C["bg_sidebar"]
        for w in (info["frame"], info["inner"], info["lbl"], info["ico"]):
            w.configure(bg=bg)

    def _show_page(self, key):
        old = self._page
        self._page = key

        # Update nav styling
        for k, info in self._nav_btns.items():
            active = (k == key)
            bg   = C["bg_active"] if active else C["bg_sidebar"]
            fg   = C["text"] if active else C["text_sec"]
            ind  = C["accent"] if active else C["bg_sidebar"]
            dfg  = C["accent"] if active else C["text_dim"]
            for w in (info["frame"], info["inner"]):
                w.configure(bg=bg)
            info["lbl"].configure(bg=bg, fg=fg)
            info["ico"].configure(bg=bg, fg=dfg)
            info["ind"].configure(bg=ind)

        # Swap page
        for k, f in self._pages.items():
            f.pack_forget()
        self._pages[key].pack(fill="both", expand=True)

    # ─────────────────────────────────────────────
    # PAGE: SCAN
    # ─────────────────────────────────────────────

    def _build_page_scan(self):
        p = self._pages["scan"]

        # ── Page header ──
        self._page_header(p, "Scan", "Configure scan target and credentials")

        scroll_outer = tk.Frame(p, bg=C["bg"])
        scroll_outer.pack(fill="both", expand=True)

        # Two-column layout
        cols = tk.Frame(scroll_outer, bg=C["bg"])
        cols.pack(fill="both", expand=True, padx=24, pady=16)
        cols.grid_columnconfigure(0, weight=3)
        cols.grid_columnconfigure(1, weight=2)
        cols.grid_rowconfigure(0, weight=1)

        left_col = tk.Frame(cols, bg=C["bg"])
        left_col.grid(row=0, column=0, sticky="nsew", padx=(0,12))

        right_col = tk.Frame(cols, bg=C["bg"])
        right_col.grid(row=0, column=1, sticky="nsew")

        # ── TARGET CARD ──
        tc = self._card(left_col, "Scan Target", icon="⊕")
        tc.pack(fill="x", pady=(0, 14))

        tk.Label(tc, text="Repository path or GitHub URL",
                 bg=C["bg_card"], fg=C["text_sec"],
                 font=(C["font_ui"], 13)).pack(anchor="w", padx=20, pady=(0,8))

        path_row = tk.Frame(tc, bg=C["bg_card"])
        path_row.pack(fill="x", padx=20, pady=(0, 14))

        ctk.CTkEntry(
            path_row,
            textvariable=self._target_var,
            placeholder_text="  /path/to/repo   or   https://github.com/owner/repo",
            font=(C["font_ui"], 14),
            fg_color=C["bg_input"],
            border_color=C["border_hi"],
            border_width=1,
            text_color=C["text"],
            placeholder_text_color=C["text_dim"],
            height=42, corner_radius=6,
        ).pack(side="left", fill="x", expand=True, padx=(0, 10))

        ctk.CTkButton(
            path_row, text="Browse",
            font=(C["font_ui"], 13),
            fg_color=C["bg_hover"],
            border_width=1, border_color=C["border_hi"],
            text_color=C["text_sec"],
            hover_color=C["bg_active"],
            height=42, width=90, corner_radius=6,
            command=self._browse,
        ).pack(side="left")

        # ── CREDENTIALS CARD ──
        cc = self._card(left_col, "Credentials", icon="🔑")
        cc.pack(fill="x", pady=(0, 14))

        creds_grid = tk.Frame(cc, bg=C["bg_card"])
        creds_grid.pack(fill="x", padx=20, pady=(0, 16))
        creds_grid.grid_columnconfigure(1, weight=1)

        for row_i, (lbl, var_name, placeholder, env) in enumerate([
            ("GitHub Token", "_gh_token_var", "ghp_...  (required for private repos)", "GITHUB_TOKEN"),
            ("OpenAI Key",   "_key_var",      "sk-...   (enables AI threat triage)",   "OPENAI_API_KEY"),
        ]):
            tk.Label(creds_grid, text=lbl, bg=C["bg_card"], fg=C["text_sec"],
                      font=(C["font_ui"], 13)
                      ).grid(row=row_i, column=0, sticky="w", padx=(0,16), pady=6)
            var = tk.StringVar(value=os.getenv(env, ""))
            setattr(self, var_name, var)
            ctk.CTkEntry(creds_grid,
                          textvariable=var,
                          placeholder_text=placeholder,
                          font=(C["font_ui"], 13),
                          fg_color=C["bg_input"],
                          border_color=C["border"],
                          border_width=1,
                          text_color=C["text"],
                          placeholder_text_color=C["text_dim"],
                          show="*", height=38, corner_radius=5,
                          ).grid(row=row_i, column=1, sticky="ew", pady=6)

        # ── MAIN SCAN BUTTON ──
        btn_card = tk.Frame(left_col, bg=C["bg"])
        btn_card.pack(fill="x", pady=(0, 14))

        self._big_scan_btn = ctk.CTkButton(
            btn_card,
            text="▶   INITIALIZE SCAN",
            font=(C["font_ui"], 17, "bold"),
            fg_color=C["accent"],
            hover_color=C["accent_dim"],
            text_color="#ffffff",
            height=58,
            corner_radius=8,
            command=self._start_scan,
        )
        self._big_scan_btn.pack(fill="x")

        # ── PROGRESS / LOG CARD ──
        log_card = self._card(left_col, "Scan Log", icon="◈")
        log_card.pack(fill="both", expand=True)

        self._prog_lbl = tk.Label(log_card, text="Ready to scan",
                                   bg=C["bg_card"], fg=C["text_dim"],
                                   font=(C["font_ui"], 12), anchor="w")
        self._prog_lbl.pack(anchor="w", padx=20, pady=(0, 8))

        log_wrap = tk.Frame(log_card, bg=C["bg"],
                            highlightbackground=C["border"], highlightthickness=1)
        log_wrap.pack(fill="both", expand=True, padx=20, pady=(0, 16))

        self._log = tk.Text(log_wrap,
                             bg=C["bg"], fg=C["text_sec"],
                             font=(C["font_mono"], 12),
                             relief="flat", padx=12, pady=10,
                             state="disabled", wrap="word",
                             insertbackground=C["accent"])
        log_sb = tk.Scrollbar(log_wrap, command=self._log.yview,
                               bg=C["bg_panel"], troughcolor=C["bg"])
        log_sb.pack(side="right", fill="y")
        self._log.pack(fill="both", expand=True)
        self._log.configure(yscrollcommand=log_sb.set)

        for tag, fg in [
            ("INFO",    C["text_sec"]), ("SCAN",    C["blue"]),
            ("SUCCESS", C["success"]),  ("WARNING", C["high"]),
            ("MEDIUM",  C["medium"]),   ("HIGH",    C["high"]),
            ("CRITICAL",C["critical"]), ("ERROR",   C["critical"]),
            ("LOW",     C["low"]),
        ]:
            self._log.tag_configure(tag, foreground=fg)

        # ── RIGHT COLUMN: stat cards + AI brief ──
        self._build_scan_right(right_col)

    def _build_scan_right(self, parent):
        # Metric cards
        mc = self._card(parent, "Scan Results", icon="◉")
        mc.pack(fill="x", pady=(0, 14))

        self._stat_cards = {}
        grid = tk.Frame(mc, bg=C["bg_card"])
        grid.pack(fill="x", padx=16, pady=(0, 16))
        grid.grid_columnconfigure((0,1), weight=1)

        defs = [
            ("CRITICAL", C["critical"], C["crit_bg"], 0, 0),
            ("HIGH",     C["high"],     C["high_bg"], 0, 1),
            ("MEDIUM",   C["medium"],   C["med_bg"],  1, 0),
            ("LOW",      C["low"],      C["low_bg"],  1, 1),
        ]
        for label, color, bg, row, col in defs:
            cell = tk.Frame(grid, bg=bg,
                            highlightbackground=color,
                            highlightthickness=1)
            cell.grid(row=row, column=col, padx=6, pady=6, sticky="ew")

            n = tk.Label(cell, text="—",
                          bg=bg, fg=color,
                          font=(C["font_ui"], 28, "bold"))
            n.pack(pady=(14, 2))
            tk.Label(cell, text=label,
                     bg=bg, fg=color,
                     font=(C["font_ui"], 11, "bold")).pack(pady=(0, 14))
            self._stat_cards[label] = (n, bg)

        # Files scanned
        files_row = tk.Frame(mc, bg=C["bg_card"])
        files_row.pack(fill="x", padx=20, pady=(0, 16))

        tk.Label(files_row, text="Files Analyzed",
                 bg=C["bg_card"], fg=C["text_sec"],
                 font=(C["font_ui"], 13)).pack(side="left")
        self._files_lbl = tk.Label(files_row, text="—",
                                    bg=C["bg_card"], fg=C["text"],
                                    font=(C["font_ui"], 13, "bold"))
        self._files_lbl.pack(side="right")

        # AI Brief card
        ai_card = self._card(parent, "AI Threat Brief", icon="◎")
        ai_card.pack(fill="both", expand=True)

        self._ai_text = tk.Text(
            ai_card,
            bg=C["bg_card"], fg=C["text_sec"],
            font=(C["font_ui"], 13),
            relief="flat", padx=16, pady=12,
            state="disabled", wrap="word",
            height=14,
        )
        ai_sb = tk.Scrollbar(ai_card, command=self._ai_text.yview,
                              bg=C["bg_panel"], troughcolor=C["bg_card"])
        ai_sb.pack(side="right", fill="y", padx=(0, 4), pady=(0, 12))
        self._ai_text.pack(fill="both", expand=True, padx=(0, 0), pady=(0, 12))
        self._ai_text.configure(yscrollcommand=ai_sb.set)

        # AI text tags for formatting
        self._ai_text.tag_configure("heading",
            foreground=C["accent"],
            font=(C["font_ui"], 13, "bold"))
        self._ai_text.tag_configure("score",
            foreground=C["high"],
            font=(C["font_ui"], 14, "bold"))
        self._ai_text.tag_configure("body",
            foreground=C["text_sec"],
            font=(C["font_ui"], 13))

        self._set_ai("AI threat analysis will appear here after scanning.\n\nWith an OpenAI key entered above, you'll get:\n· Executive threat summary\n· Top attack vectors\n· Prioritized remediation actions\n· Supply chain risk score (0–10)\n· Threat actor TTP alignment\n\nOn clean scans (0 findings), AI will confirm clean status.")

        # Export buttons
        exp_row = tk.Frame(ai_card, bg=C["bg_card"])
        exp_row.pack(fill="x", padx=16, pady=(0, 16))

        self._export_html_btn = ctk.CTkButton(
            exp_row, text="Export HTML Report",
            font=(C["font_ui"], 13, "bold"),
            fg_color=C["accent"], hover_color=C["accent_dim"],
            text_color="#ffffff",
            height=38, corner_radius=6,
            command=self._export_html, state="disabled",
        )
        self._export_html_btn.pack(side="left", padx=(0, 8), fill="x", expand=True)

        self._export_sarif_btn = ctk.CTkButton(
            exp_row, text="Export SARIF",
            font=(C["font_ui"], 13),
            fg_color="transparent",
            border_width=1, border_color=C["blue"],
            text_color=C["blue"],
            hover_color=C["low_bg"],
            height=38, corner_radius=6,
            command=self._export_sarif, state="disabled",
        )
        self._export_sarif_btn.pack(side="left", fill="x", expand=True)

    # ─────────────────────────────────────────────
    # PAGE: FINDINGS
    # ─────────────────────────────────────────────

    def _build_page_findings(self):
        p = self._pages["findings"]
        self._page_header(p, "Findings", "All detected issues from the latest scan")

        # Filter toolbar
        toolbar = tk.Frame(p, bg=C["bg_panel"],
                           highlightbackground=C["border"], highlightthickness=1)
        toolbar.pack(fill="x")

        tf = tk.Frame(toolbar, bg=C["bg_panel"])
        tf.pack(side="left", padx=16, pady=10)

        tk.Label(tf, text="Filter:",
                 bg=C["bg_panel"], fg=C["text_sec"],
                 font=(C["font_ui"], 13)).pack(side="left", padx=(0, 12))

        self._filter_btns = {}
        for sev, color in [("ALL", C["text"]), ("CRITICAL", C["critical"]),
                            ("HIGH", C["high"]), ("MEDIUM", C["medium"]),
                            ("LOW", C["low"])]:
            b = ctk.CTkButton(
                tf, text=sev,
                font=(C["font_ui"], 12, "bold"),
                fg_color=C["accent"] if sev == "ALL" else "transparent",
                border_width=1,
                border_color=C["accent"] if sev == "ALL" else C["border"],
                text_color="#fff" if sev == "ALL" else color,
                hover_color=C["bg_hover"],
                height=32, width=90, corner_radius=6,
                command=lambda s=sev: self._apply_filter(s),
            )
            b.pack(side="left", padx=4)
            self._filter_btns[sev] = b

        self._find_count_lbl = tk.Label(toolbar, text="0 findings",
                                         bg=C["bg_panel"], fg=C["text_sec"],
                                         font=(C["font_ui"], 13))
        self._find_count_lbl.pack(side="right", padx=20)

        # Findings scroll area
        fw = tk.Frame(p, bg=C["bg"])
        fw.pack(fill="both", expand=True)

        self._f_canvas = tk.Canvas(fw, bg=C["bg"], bd=0, highlightthickness=0)
        f_sb = ttk.Scrollbar(fw, orient="vertical", command=self._f_canvas.yview)
        f_sb.pack(side="right", fill="y")
        self._f_canvas.pack(side="left", fill="both", expand=True)
        self._f_canvas.configure(yscrollcommand=f_sb.set)

        self._f_inner = tk.Frame(self._f_canvas, bg=C["bg"])
        self._f_win = self._f_canvas.create_window((0,0), window=self._f_inner, anchor="nw")

        self._f_inner.bind("<Configure>",
            lambda e: self._f_canvas.configure(scrollregion=self._f_canvas.bbox("all")))
        self._f_canvas.bind("<Configure>",
            lambda e: self._f_canvas.itemconfig(self._f_win, width=e.width))
        self._f_canvas.bind_all("<MouseWheel>",
            lambda e: self._f_canvas.yview_scroll(int(-1*(e.delta/120)), "units"))

        # Empty state label
        self._empty_lbl = tk.Label(self._f_inner,
            text="No findings yet.\nRun a scan to see results here.",
            bg=C["bg"], fg=C["text_dim"],
            font=(C["font_ui"], 15),
            justify="center")
        self._empty_lbl.pack(pady=80)

    # ─────────────────────────────────────────────
    # PAGE: HISTORY
    # ─────────────────────────────────────────────

    def _build_page_history(self):
        p = self._pages["history"]
        self._page_header(p, "Scan History", "Previous scans stored locally")

        toolbar = tk.Frame(p, bg=C["bg_panel"],
                           highlightbackground=C["border"], highlightthickness=1)
        toolbar.pack(fill="x")

        ctk.CTkButton(toolbar, text="↺  Refresh",
                       font=(C["font_ui"],13),
                       fg_color="transparent", border_width=1,
                       border_color=C["border_hi"], text_color=C["text_sec"],
                       hover_color=C["bg_hover"], height=34, width=110,
                       corner_radius=6, command=self._refresh_history,
                       ).pack(side="left", padx=16, pady=10)

        self._load_scan_btn = ctk.CTkButton(
            toolbar, text="Load Selected",
            font=(C["font_ui"],13,"bold"),
            fg_color=C["accent"], hover_color=C["accent_dim"],
            text_color="#fff", height=34, width=130, corner_radius=6,
            command=self._load_hist_scan, state="disabled",
        )
        self._load_scan_btn.pack(side="left", padx=(0,0), pady=10)

        # Treeview
        style = ttk.Style()
        style.theme_use("default")
        style.configure("PW.Treeview",
            background=C["bg_card"], fieldbackground=C["bg_card"],
            foreground=C["text"], font=(C["font_ui"],13),
            rowheight=44, borderwidth=0, relief="flat")
        style.configure("PW.Treeview.Heading",
            background=C["bg_panel"], foreground=C["text_sec"],
            font=(C["font_ui"],12,"bold"), relief="flat",
            borderwidth=0)
        style.map("PW.Treeview",
            background=[("selected", C["bg_active"])],
            foreground=[("selected", C["text"])])

        tree_wrap = tk.Frame(p, bg=C["bg"])
        tree_wrap.pack(fill="both", expand=True, padx=20, pady=16)

        cols = ("scan_id","target","time","total","crit","high","med","low")
        self._hist_tree = ttk.Treeview(tree_wrap, columns=cols,
                                        show="headings", style="PW.Treeview")

        heads = [("scan_id","Scan ID",130),("target","Target",240),
                 ("time","Timestamp",150),("total","Total",70),
                 ("crit","CRIT",60),("high","HIGH",60),
                 ("med","MED",60),("low","LOW",60)]
        for col, label, width in heads:
            self._hist_tree.heading(col, text=label, anchor="w")
            self._hist_tree.column(col, width=width, minwidth=50, anchor="w")

        h_sb = ttk.Scrollbar(tree_wrap, orient="vertical",
                              command=self._hist_tree.yview)
        self._hist_tree.configure(yscrollcommand=h_sb.set)
        h_sb.pack(side="right", fill="y")
        self._hist_tree.pack(fill="both", expand=True)
        self._hist_tree.bind("<<TreeviewSelect>>", self._on_history_select)
        self._refresh_history()

    # ─────────────────────────────────────────────
    # PAGE: REMEDIATION
    # ─────────────────────────────────────────────

    def _build_page_remediation(self):
        p = self._pages["remediation"]
        self._page_header(p, "Remediation Guide",
                          "Step-by-step fixes for every finding category")

        # Scrollable cards
        outer = tk.Frame(p, bg=C["bg"])
        outer.pack(fill="both", expand=True)

        canvas = tk.Canvas(outer, bg=C["bg"], bd=0, highlightthickness=0)
        sb = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        sb.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        canvas.configure(yscrollcommand=sb.set)

        inner = tk.Frame(canvas, bg=C["bg"])
        win = canvas.create_window((0,0), window=inner, anchor="nw")
        inner.bind("<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>",
            lambda e: canvas.itemconfig(win, width=e.width))

        for cat, text in REMEDIATION.items():
            card_outer = tk.Frame(inner, bg=C["bg_card"],
                                   highlightbackground=C["border"],
                                   highlightthickness=1)
            card_outer.pack(fill="x", padx=20, pady=8)

            # Colored left accent bar
            sev_color = {
                "Secrets":              C["critical"],
                "Install Hooks":        C["high"],
                "Ungated Publish":      C["high"],
                "Suspicious Commands":  C["critical"],
                "Excessive Permissions":C["medium"],
                "Supply Chain":         C["high"],
                "Steganography":        C["medium"],
            }.get(cat, C["blue"])

            tk.Frame(card_outer, bg=sev_color, width=5).pack(side="left", fill="y")

            body = tk.Frame(card_outer, bg=C["bg_card"])
            body.pack(side="left", fill="x", expand=True, padx=20, pady=16)

            tk.Label(body, text=cat.upper(),
                     bg=C["bg_card"], fg=sev_color,
                     font=(C["font_ui"], 15, "bold"),
                     anchor="w").pack(fill="x")

            tk.Frame(body, bg=C["border"], height=1).pack(fill="x", pady=(8, 10))

            lines = text.strip().split("\n")
            for line in lines:
                is_numbered = bool(re.match(r"^\d+\.", line))
                is_urgent   = line.startswith("IMMEDIATE") or line.startswith("GATE") or \
                              line.startswith("AUDIT") or line.startswith("PIN") or \
                              line.startswith("REMOVE") or line.startswith("BINARY") or \
                              line.startswith("PRINCIPLE")
                color = C["text"] if (is_numbered or is_urgent) else C["text_sec"]
                font_w = "bold" if is_urgent else "normal"
                fg = sev_color if is_urgent else color

                tk.Label(body, text=line, bg=C["bg_card"], fg=fg,
                          font=(C["font_ui"], 13, font_w),
                          anchor="w", justify="left",
                          wraplength=800).pack(fill="x", pady=2)

    # ─────────────────────────────────────────────
    # PAGE: ABOUT
    # ─────────────────────────────────────────────

    def _build_page_about(self):
        p = self._pages["about"]
        self._page_header(p, "About PIPEWATCH", "Tool information and open source license")

        content = tk.Frame(p, bg=C["bg"])
        content.pack(fill="both", expand=True, padx=24, pady=16)

        about_card = self._card(content, "PIPEWATCH  v3.0", icon="⬡")
        about_card.pack(fill="x", pady=(0, 14))

        info_lines = [
            ("Product",   "PIPEWATCH v3.0 — CI/CD Supply Chain Auditor"),
            ("Company",   "NEATLABS  ·  Security 360, LLC (SDVOSB)"),
            ("Author",    "Randy — Founder, 28+ years federal cybersecurity"),
            ("License",   "MIT License — Attribution required (NEATLABS / Security 360, LLC)"),
            ("GitHub",    "github.com/neatlabs-ai/pipewatch"),
            ("Ignore",    "Add .pipewatchignore to any repo to suppress known FPs"),
            ("Database",  DB_PATH),
        ]
        for label, val in info_lines:
            row = tk.Frame(about_card, bg=C["bg_card"])
            row.pack(fill="x", padx=20, pady=5)
            tk.Label(row, text=f"{label}:", bg=C["bg_card"], fg=C["text_sec"],
                      font=(C["font_ui"], 13), width=10, anchor="w").pack(side="left")
            tk.Label(row, text=val, bg=C["bg_card"], fg=C["text"],
                      font=(C["font_ui"], 13), anchor="w").pack(side="left", padx=(8, 0))

        tk.Frame(about_card, bg=C["bg_card"], height=10).pack()

        # Detection coverage
        cov_card = self._card(content, "Detection Coverage", icon="◈")
        cov_card.pack(fill="x")

        cov_grid = tk.Frame(cov_card, bg=C["bg_card"])
        cov_grid.pack(fill="x", padx=20, pady=(0,16))
        cov_grid.grid_columnconfigure((0,1,2), weight=1)

        items = [
            ("Secret Signatures",     "15", C["critical"]),
            ("Install Hook Rules",     "7",  C["high"]),
            ("Publish Gate Rules",     "7",  C["high"]),
            ("Suspicious Commands",   "14",  C["critical"]),
            ("Permission Checks",      "6",  C["medium"]),
            ("Supply Chain Rules",     "6",  C["high"]),
            ("Entropy Analysis",  "Binary",  C["blue"]),
            ("SARIF 2.1 Export",     "Yes",  C["success"]),
            ("GitHub URL Scan",       "Yes",  C["success"]),
        ]
        for i, (label, count, color) in enumerate(items):
            cell = tk.Frame(cov_grid, bg=C["bg_hover"],
                            highlightbackground=C["border"], highlightthickness=1)
            cell.grid(row=i//3, column=i%3, padx=6, pady=6, sticky="ew")
            tk.Label(cell, text=count, bg=C["bg_hover"], fg=color,
                      font=(C["font_ui"], 20, "bold")).pack(pady=(12,2))
            tk.Label(cell, text=label, bg=C["bg_hover"], fg=C["text_sec"],
                      font=(C["font_ui"], 11)).pack(pady=(0,12))

    # ─────────────────────────────────────────────
    # UI HELPERS
    # ─────────────────────────────────────────────

    def _page_header(self, parent, title, subtitle=""):
        hdr = tk.Frame(parent, bg=C["bg_panel"],
                       highlightbackground=C["border"], highlightthickness=1)
        hdr.pack(fill="x")

        inner = tk.Frame(hdr, bg=C["bg_panel"])
        inner.pack(side="left", padx=24, pady=16)

        tk.Label(inner, text=title, bg=C["bg_panel"], fg=C["text"],
                  font=(C["font_ui"], 20, "bold"), anchor="w").pack(anchor="w")
        if subtitle:
            tk.Label(inner, text=subtitle, bg=C["bg_panel"], fg=C["text_sec"],
                      font=(C["font_ui"], 13), anchor="w").pack(anchor="w")

    def _card(self, parent, title, icon=""):
        outer = tk.Frame(parent, bg=C["bg_card"],
                         highlightbackground=C["border"], highlightthickness=1)

        hdr = tk.Frame(outer, bg=C["bg_card"])
        hdr.pack(fill="x", padx=20, pady=(14, 10))

        if icon:
            tk.Label(hdr, text=icon, bg=C["bg_card"], fg=C["accent"],
                      font=(C["font_ui"], 14)).pack(side="left", padx=(0, 8))

        tk.Label(hdr, text=title, bg=C["bg_card"], fg=C["text"],
                  font=(C["font_ui"], 14, "bold"), anchor="w").pack(side="left")

        tk.Frame(outer, bg=C["border"], height=1).pack(fill="x", padx=0)
        tk.Frame(outer, bg=C["bg_card"], height=12).pack()

        return outer

    # ─────────────────────────────────────────────
    # STATUS BAR
    # ─────────────────────────────────────────────

    def _build_statusbar(self):
        sb = tk.Frame(self._main, bg=C["bg_panel"],
                      highlightbackground=C["border"], highlightthickness=1,
                      height=30)
        sb.pack(fill="x", side="bottom")
        sb.pack_propagate(False)

        self._sb_lbl = tk.Label(sb,
            text=f"  PIPEWATCH v3.0  ·  NEATLABS / Security 360, LLC  ·  "
                 f"MIT License  ·  github.com/neatlabs-ai/pipewatch",
            bg=C["bg_panel"], fg=C["text_dim"],
            font=(C["font_ui"], 11), anchor="w")
        self._sb_lbl.pack(side="left", fill="x", expand=True, padx=6)

    # ─────────────────────────────────────────────
    # ANIMATIONS
    # ─────────────────────────────────────────────

    def _tick_pulse(self):
        if self._scanning:
            cols = [C["accent"], C["accent_dim"], C["accent_dim"], C["accent"]]
            self._pulse_cv.itemconfig(self._pulse_dot, fill=cols[self._anim % 4])
            self._anim += 1
        else:
            self._pulse_cv.itemconfig(self._pulse_dot, fill=C["accent"])
        self.after(350, self._tick_pulse)

    def _tick_clock(self):
        self._clock_lbl.configure(
            text=datetime.datetime.now().strftime("%Y-%m-%d  %H:%M:%S"))
        self.after(1000, self._tick_clock)

    # ─────────────────────────────────────────────
    # THEME TOGGLE
    # ─────────────────────────────────────────────

    def _toggle_theme(self):
        global C, DARK, LIGHT
        if self._theme_name == "dark":
            self._theme_name = "light"
            C.update(LIGHT)
            ctk.set_appearance_mode("light")
            self._theme_btn.configure(text="◑  Dark")
        else:
            self._theme_name = "dark"
            C.update(DARK)
            ctk.set_appearance_mode("dark")
            self._theme_btn.configure(text="◐  Light")
        # Full restart of UI — simplest reliable approach for full re-theme
        messagebox.showinfo("Theme Changed",
            "Theme switched! Restart PIPEWATCH for full effect.\n"
            "(Close and reopen the app.)")

    # ─────────────────────────────────────────────
    # SCAN FLOW
    # ─────────────────────────────────────────────

    def _browse(self):
        d = filedialog.askdirectory(title="Select Repository / Project Directory")
        if d:
            self._target_var.set(d)

    def _start_scan(self):
        target = self._target_var.get().strip()
        if not target:
            messagebox.showwarning("No Target",
                "Enter a local directory path or GitHub URL to scan.")
            return

        api_key = self._key_var.get().strip()
        if api_key:
            openai.api_key = api_key

        self._findings   = []
        self._ai_brief   = ""
        self._scan_id    = f"PW-{int(time.time())}"
        self._scanning   = True
        self._tmp_dir    = None

        self._clear_findings_ui()
        self._clear_log()
        self._set_ai("⟳  Scanning...  AI brief will appear here when complete.")
        self._reset_stats()
        self._apply_filter("ALL", redraw=False)

        self._scan_btn.configure(state="disabled", text="▶   Scanning...")
        self._big_scan_btn.configure(state="disabled", text="▶   SCANNING...")
        self._abort_btn.configure(state="normal")
        self._export_html_btn.configure(state="disabled")
        self._export_sarif_btn.configure(state="disabled")
        self._status_lbl.configure(text="SCANNING", fg=C["high"])
        self._prog_var.set(0)

        self._show_page("scan")

        self._scan_thread = threading.Thread(
            target=self._scan_worker, args=(target,), daemon=True)
        self._scan_thread.start()

    def _scan_worker(self, target):
        scan_dir = target
        tmp_root = None
        is_github = "github.com/" in target.lower()
        owner, repo = "", ""

        if is_github:
            try:
                self._cb_log(f"[GitHub]  Parsing: {target}", "INFO")
                owner, repo = parse_github_url(target)
                gh_token = self._gh_token_var.get().strip() or None
                scan_dir, tmp_root = download_github_repo(
                    owner, repo, gh_token, log_cb=self._cb_log)
                self._cb_log(f"[GitHub]  Ready — scanning {owner}/{repo}", "SUCCESS")
            except Exception as e:
                self._cb_log(f"[ERROR]  GitHub download failed: {e}", "ERROR")
                self.after(0, self._scan_done)
                return
        elif not os.path.isdir(target):
            self._cb_log("[ERROR]  Path not found and not a GitHub URL.", "ERROR")
            self.after(0, self._scan_done)
            return

        self._scanner = PipeWatchScanner(
            on_log=self._cb_log,
            on_finding=self._cb_finding,
            on_progress=self._cb_progress,
        )

        try:
            findings = self._scanner.scan(scan_dir)
            self._findings = findings

            counts = {s: sum(1 for f in findings if f["severity"] == s)
                      for s in ("CRITICAL","HIGH","MEDIUM","LOW")}
            self.after(0, lambda: self._update_stats(counts,
                                                      self._scanner.files_scanned))

            self._cb_progress(90, "Running AI threat analysis...")
            self._cb_log("─" * 52, "INFO")
            self._cb_log("[AI]  Generating threat intelligence brief...", "INFO")
            brief = ai_triage(findings, target)
            self._ai_brief = brief
            self.after(0, lambda: self._set_ai(brief))
            self._cb_log("[AI]  Analysis complete.", "SUCCESS")

            disp = f"{target}" + (f"  ({owner}/{repo})" if is_github else "")
            db_save(self._scan_id, disp,
                    self._scanner.files_scanned, findings, brief)

            self._cb_progress(100,
                f"Scan complete — {len(findings)} findings in {self._scanner.files_scanned} files")
            self._cb_log("─" * 52, "INFO")
            self._cb_log(
                f"[✓]  {self._scan_id}  complete  ·  "
                f"CRIT:{counts['CRITICAL']}  HIGH:{counts['HIGH']}  "
                f"MED:{counts['MEDIUM']}  LOW:{counts['LOW']}",
                "SUCCESS")

        except Exception as e:
            self._cb_log(f"[ERROR]  {e}", "ERROR")

        if tmp_root and os.path.exists(tmp_root):
            try: shutil.rmtree(tmp_root)
            except: pass

        self.after(0, self._scan_done)

    def _scan_done(self):
        self._scanning = False
        self._scan_btn.configure(state="normal",  text="▶   SCAN")
        self._big_scan_btn.configure(state="normal", text="▶   INITIALIZE SCAN")
        self._abort_btn.configure(state="disabled")
        self._export_html_btn.configure(state="normal")
        self._export_sarif_btn.configure(state="normal")
        self._status_lbl.configure(text="COMPLETE", fg=C["success"])
        self._sb_lbl.configure(
            text=f"  {self._scan_id}  ·  {len(self._findings)} findings  ·  Scan complete")
        self._refresh_history()
        # Auto-switch to findings if we got results
        if self._findings:
            self._show_page("findings")

    def _abort_scan(self):
        if self._scanner:
            self._scanner.stop()
        self._scan_done()
        self._cb_log("[!]  Scan aborted by operator.", "WARNING")
        self._status_lbl.configure(text="ABORTED", fg=C["high"])

    # ─────────────────────────────────────────────
    # CALLBACKS
    # ─────────────────────────────────────────────

    def _cb_log(self, msg, lvl="INFO"):
        def _do():
            ts = datetime.datetime.now().strftime("%H:%M:%S")
            self._log.configure(state="normal")
            self._log.insert("end", f"[{ts}]  {msg}\n", lvl)
            self._log.configure(state="disabled")
            self._log.see("end")
        self.after(0, _do)

    def _cb_finding(self, finding):
        def _do():
            if (self._filter == "ALL" or finding["severity"] == self._filter):
                self._render_card(finding)
            n = len(self._findings)
            self._find_count_lbl.configure(text=f"{n} findings")
        self.after(0, _do)

    def _cb_progress(self, val, msg=""):
        def _do():
            self._prog_var.set(val / 100)
            if msg:
                self._prog_lbl.configure(text=msg)
                self._sb_lbl.configure(text=f"  {msg}")
        self.after(0, _do)

    # ─────────────────────────────────────────────
    # FILTER
    # ─────────────────────────────────────────────

    def _apply_filter(self, sev, redraw=True):
        self._filter = sev
        for s, btn in self._filter_btns.items():
            col = {"ALL":C["text"],"CRITICAL":C["critical"],
                   "HIGH":C["high"],"MEDIUM":C["medium"],"LOW":C["low"]}[s]
            active = (s == sev)
            btn.configure(
                fg_color=C["accent"] if active else "transparent",
                border_color=C["accent"] if active else C["border"],
                text_color="#fff" if active else col,
            )
        if redraw:
            self._clear_findings_ui()
            subset = self._findings if sev == "ALL" else \
                [f for f in self._findings if f["severity"] == sev]
            for f in subset:
                self._render_card(f)
            n = len(subset)
            self._find_count_lbl.configure(text=f"{n} findings")

    # ─────────────────────────────────────────────
    # HISTORY
    # ─────────────────────────────────────────────

    def _refresh_history(self):
        try:
            for row in self._hist_tree.get_children():
                self._hist_tree.delete(row)
            for r in db_history():
                sid, target, ts, total, crit, high, med, low = \
                    r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]
                ts_fmt  = ts[:16].replace("T", "  ") if ts else ""
                tgt_str = (target[:50] + "…") if len(target) > 50 else target
                self._hist_tree.insert("", "end",
                    values=(sid, tgt_str, ts_fmt, total, crit, high, med, low))
        except Exception:
            pass

    def _on_history_select(self, event):
        sel = self._hist_tree.selection()
        self._load_scan_btn.configure(state="normal" if sel else "disabled")
        self._hist_sel = sel[0] if sel else None

    def _load_hist_scan(self):
        if not self._hist_sel: return
        values = self._hist_tree.item(self._hist_sel)["values"]
        scan_id = values[0]
        findings = db_findings_for_scan(scan_id)
        if not findings:
            messagebox.showinfo("No Data", "No findings stored for this scan.")
            return
        self._findings = findings
        self._scan_id  = scan_id
        self._clear_findings_ui()
        for f in findings:
            self._render_card(f)
        n = len(findings)
        self._find_count_lbl.configure(text=f"{n} findings")
        counts = {s: sum(1 for f in findings if f["severity"] == s)
                  for s in ("CRITICAL","HIGH","MEDIUM","LOW")}
        self._update_stats(counts, 0)
        self._export_html_btn.configure(state="normal")
        self._export_sarif_btn.configure(state="normal")
        self._set_ai(f"Loaded scan:  {scan_id}\n\n{n} findings restored from scan history.")
        self._show_page("findings")

    # ─────────────────────────────────────────────
    # EXPORTS
    # ─────────────────────────────────────────────

    def _export_html(self):
        if not self._findings:
            messagebox.showinfo("No Data", "Run a scan first."); return
        path = filedialog.asksaveasfilename(
            defaultextension=".html",
            filetypes=[("HTML Report","*.html"),("All Files","*.*")],
            initialfile=f"PIPEWATCH_{self._scan_id}.html")
        if path:
            html = build_html(self._scan_id, self._target_var.get(),
                              self._findings, self._ai_brief,
                              self._scanner.files_scanned if self._scanner else 0)
            with open(path, "w", encoding="utf-8") as fh: fh.write(html)
            webbrowser.open(f"file:///{os.path.abspath(path)}")
            self._cb_log(f"[✓]  HTML report → {path}", "SUCCESS")

    def _export_sarif(self):
        if not self._findings:
            messagebox.showinfo("No Data", "Run a scan first."); return
        path = filedialog.asksaveasfilename(
            defaultextension=".sarif",
            filetypes=[("SARIF 2.1","*.sarif"),("JSON","*.json")],
            initialfile=f"PIPEWATCH_{self._scan_id}.sarif")
        if path:
            sarif = build_sarif(self._scan_id, self._target_var.get(), self._findings)
            with open(path, "w", encoding="utf-8") as fh: fh.write(sarif)
            self._cb_log(f"[✓]  SARIF → {path}", "SUCCESS")
            messagebox.showinfo("SARIF Exported",
                f"SARIF 2.1.0 saved:\n{path}\n\n"
                "Upload at GitHub → Security → Code scanning → Upload SARIF")

    # ─────────────────────────────────────────────
    # UI STATE MUTATIONS
    # ─────────────────────────────────────────────

    def _reset_stats(self):
        for key, (lbl, bg) in self._stat_cards.items():
            lbl.configure(text="—")
        self._files_lbl.configure(text="—")
        self._side_files_lbl.configure(text="Files scanned: —")
        self._side_scan_id_lbl.configure(text="")
        for lbl in self._side_stats.values():
            lbl.configure(text="—")

    def _update_stats(self, counts, files):
        for key, (lbl, bg) in self._stat_cards.items():
            lbl.configure(text=str(counts.get(key, 0)))
        self._files_lbl.configure(text=f"{files:,}")
        self._side_files_lbl.configure(text=f"Files scanned: {files:,}")
        self._side_scan_id_lbl.configure(text=self._scan_id or "")
        for label, lbl in self._side_stats.items():
            lbl.configure(text=str(counts.get(label, 0)))

    def _clear_findings_ui(self):
        for w in self._f_inner.winfo_children():
            w.destroy()
        self._empty_lbl = tk.Label(self._f_inner,
            text="No findings yet.\nRun a scan to see results here.",
            bg=C["bg"], fg=C["text_dim"],
            font=(C["font_ui"], 15), justify="center")
        self._empty_lbl.pack(pady=80)

    def _clear_log(self):
        self._log.configure(state="normal")
        self._log.delete("1.0", "end")
        self._log.configure(state="disabled")

    def _set_ai(self, text):
        self._ai_text.configure(state="normal")
        self._ai_text.delete("1.0", "end")
        self._ai_text.insert("1.0", text)
        self._ai_text.configure(state="disabled")

    # ─────────────────────────────────────────────
    # FINDING CARD RENDERER
    # ─────────────────────────────────────────────

    def _render_card(self, finding):
        # Hide empty state
        if hasattr(self, "_empty_lbl") and self._empty_lbl.winfo_exists():
            self._empty_lbl.pack_forget()

        sev   = finding.get("severity", "LOW")
        color = SEV_COLOR(sev)
        sbg   = SEV_BG(sev)
        cat   = finding.get("category", "")
        ftype = finding.get("finding_type", "")
        fpath = finding.get("file_path", "")
        lineno = finding.get("line_number", 0)
        snip  = finding.get("snippet", "")[:140]
        rem   = REMEDIATION.get(cat, "")

        # Card outer
        outer = tk.Frame(self._f_inner, bg=C["bg_card"],
                         highlightbackground=C["border"], highlightthickness=1)
        outer.pack(fill="x", padx=16, pady=4)
        outer.bind("<Button-1>", lambda e, f=outer: self._toggle_rem(f))

        # Left severity bar
        tk.Frame(outer, bg=color, width=5).pack(side="left", fill="y")

        body = tk.Frame(outer, bg=C["bg_card"])
        body.pack(side="left", fill="x", expand=True, padx=16, pady=12)
        body.bind("<Button-1>", lambda e, f=outer: self._toggle_rem(f))

        # Row 1: severity pill + type + category
        r1 = tk.Frame(body, bg=C["bg_card"])
        r1.pack(fill="x")
        r1.bind("<Button-1>", lambda e, f=outer: self._toggle_rem(f))

        # Severity badge
        badge_bg = tk.Frame(r1, bg=sbg,
                             highlightbackground=color, highlightthickness=1)
        badge_bg.pack(side="left", padx=(0, 12))
        tk.Label(badge_bg, text=f"  {sev}  ", bg=sbg, fg=color,
                  font=(C["font_ui"], 11, "bold")).pack()

        # Finding type
        tk.Label(r1, text=ftype, bg=C["bg_card"], fg=C["text"],
                  font=(C["font_ui"], 14, "bold")).pack(side="left")

        # Category tag (right-aligned)
        cat_frame = tk.Frame(r1, bg=C["bg_hover"],
                              highlightbackground=C["border_hi"], highlightthickness=1)
        cat_frame.pack(side="right")
        tk.Label(cat_frame, text=f"  {cat}  ", bg=C["bg_hover"],
                  fg=C["text_sec"], font=(C["font_ui"], 11)).pack()

        # Row 2: file path
        if fpath:
            loc = fpath + (f"  :{lineno}" if lineno else "")
            r2 = tk.Frame(body, bg=C["bg_card"])
            r2.pack(fill="x", pady=(6, 0))
            tk.Label(r2, text="📄", bg=C["bg_card"], fg=C["text_dim"],
                      font=(C["font_ui"], 11)).pack(side="left", padx=(0,6))
            tk.Label(r2, text=loc, bg=C["bg_card"], fg=C["blue"],
                      font=(C["font_mono"], 12), anchor="w").pack(side="left", fill="x")

        # Row 3: snippet
        if snip:
            r3 = tk.Frame(body, bg=C["bg_input"],
                           highlightbackground=C["border"], highlightthickness=1)
            r3.pack(fill="x", pady=(8, 0))
            tk.Label(r3, text=snip, bg=C["bg_input"], fg=C["text_sec"],
                      font=(C["font_mono"], 11), anchor="w",
                      justify="left", padx=10, pady=6,
                      wraplength=700).pack(fill="x")

        # Expand hint
        hint = tk.Label(body, text="  ▾ click to expand remediation",
                         bg=C["bg_card"], fg=C["text_dim"],
                         font=(C["font_ui"], 10), anchor="w")
        hint.pack(fill="x", pady=(6, 0))
        hint.bind("<Button-1>", lambda e, f=outer: self._toggle_rem(f))

        # Collapsible remediation
        rem_frame = tk.Frame(outer, bg=C["accent_glow"],
                              highlightbackground=C["accent_dim"],
                              highlightthickness=1)
        rem_lbl = tk.Label(rem_frame,
                            text=f"REMEDIATION GUIDANCE\n\n{rem}" if rem else
                                 "No specific remediation guidance.",
                            bg=C["accent_glow"], fg=C["text"],
                            font=(C["font_ui"], 13),
                            anchor="w", justify="left",
                            wraplength=780, padx=20, pady=14)
        rem_lbl.pack(fill="x")
        rem_frame._visible = False
        outer._rem_frame   = rem_frame

        # Separator
        tk.Frame(self._f_inner, bg=C["bg"], height=2).pack(fill="x")

        self._f_canvas.update_idletasks()
        self._f_canvas.configure(scrollregion=self._f_canvas.bbox("all"))

    def _toggle_rem(self, card):
        rf = getattr(card, "_rem_frame", None)
        if rf is None: return
        if rf._visible:
            rf.pack_forget()
            rf._visible = False
        else:
            rf.pack(fill="x")
            rf._visible = True
        self._f_canvas.update_idletasks()
        self._f_canvas.configure(scrollregion=self._f_canvas.bbox("all"))


# ─────────────────────────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app = PipeWatchApp()
    app.mainloop()
