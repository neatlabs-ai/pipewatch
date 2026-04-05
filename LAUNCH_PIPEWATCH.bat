@echo off
title PIPEWATCH v3.0 — CI/CD Supply Chain Auditor — NEATLABS
color 0A

echo.
echo  ╔══════════════════════════════════════════════════════════════╗
echo  ║   PIPEWATCH v3.0  —  CI/CD Supply Chain Auditor            ║
echo  ║   NEATLABS  ·  Security 360, LLC  (SDVOSB)                 ║
echo  ║   MIT License  ·  github.com/neatlabs-ai/pipewatch         ║
echo  ╚══════════════════════════════════════════════════════════════╝
echo.

python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo  [ERROR] Python not found. Install Python 3.9+ from python.org
    pause
    exit /b 1
)

echo  [*] Checking dependencies...
pip install customtkinter openai==0.28 --quiet --disable-pip-version-check

echo  [*] Launching PIPEWATCH v3.0...
echo.

:: Optional: set your keys here or paste them in the UI
:: set OPENAI_API_KEY=sk-your-key-here
:: set GITHUB_TOKEN=ghp_your-token-here

python pipewatch.py
if %errorlevel% neq 0 (
    echo.
    echo  [ERROR] Launch failed. Check Python + dependencies above.
    pause
)
