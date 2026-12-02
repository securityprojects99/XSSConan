# XSSConan — Advanced XSS Scanner

<p align="center">
  <img src="https://img.shields.io/badge/python-3.8%2B-ffbd2e?style=flat-square" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/interface-CLI-39d353?style=flat-square" alt="CLI Tool">
  <img src="https://img.shields.io/badge/mode-Reflected%20%7C%20Stored%20%7C%20DOM-e3b341?style=flat-square" alt="Modes">
  <img src="https://img.shields.io/badge/Playwright-opsional-8b949e?style=flat-square" alt="Playwright opsional">
  <img src="https://img.shields.io/badge/pemakaian-hanya%20pengujian%20berizin-ff5f56?style=flat-square" alt="Hanya untuk pengujian berizin">
</p>

<p align="center">
  &nbsp; 🇬🇧 English (this file) | <a href="README-id.md">🇮🇩 Indonesian</a>
</p>

---

# XSSConan — Advanced XSS Scanner v4.0

An interactive Python CLI tool for testing **Cross-Site Scripting (XSS)** vulnerabilities — supporting **Reflected**, **Stored**, and **DOM** modes. The terminal UI is built with `rich` and `InquirerPy`, giving interactive menus, result tables, and progress bars.

> ⚠️ **Warning**: This tool is intended only for testing systems you own or have written permission to test (labs, CTFs, or bug bounty programs that allow it). Do not use it against public websites without authorization. Any misuse is entirely the user's own responsibility.

## Features

- **Reflected XSS**
  - Sends a payload through a GET/POST parameter and checks whether it is reflected in the response.
  - Automatic reflection-context analysis (HTML body, HTML attribute, `<script>` block, JS string, etc.).
  - Suggests a "breakout" payload based on the detected context.
- **Stored XSS**
  - Submits a payload to a storage endpoint, then performs a GET on the trigger page to check whether the payload is stored and rendered back.
- **DOM XSS** (optional, requires Playwright)
  - Opens the target URL in a headless browser (Chromium) with the payload injected into a query parameter and the `#fragment`.
  - Detects `alert()`/dialog execution and browser console errors.
- **Ready-to-use payload collection**, grouped by category:
  - `Basic Alert` — classic `alert()` payloads for quick detection.
  - `Cookie Stealer` — payloads that send `document.cookie` to a callback URL (requires `{CB}`).
  - `Keylogger` — payloads that capture keystrokes to a callback URL (requires `{CB}`).
  - `Redirect` — payloads that redirect the victim to another URL (requires `{RD}`).
  - `Polyglot` — payloads that execute across multiple contexts at once.
  - `WAF bypass` — payloads using obfuscation/encoding techniques to attempt to bypass filters/WAFs.
- Support for **custom cookies** for requests that require an authenticated session.
- Results rendered as tables (`rich.table`) with status code, reflected/stored/DOM status, and detected context.

## Requirements

- Python 3.8+
- Required dependencies:
  ```
  requests
  rich
  InquirerPy
  ```
- Optional dependency (DOM XSS mode only):
  ```
  playwright
  ```
  then install the browser:
  ```bash
  python -m playwright install chromium
  ```
  > On Termux, installing Chromium can be heavy or fail. If so, run this tool on a PC/VPS for DOM mode instead.

## Installation

```bash
pip install requests rich InquirerPy
# optional, for DOM mode:
pip install playwright
python -m playwright install chromium
```

## Usage

```bash
python xssconan.py
```

Flow:

1. Read and accept the usage warning (required — the tool exits if declined).
2. Select **"Start XSS Scan"** from the main menu.
3. Choose a mode: **Reflected**, **Stored**, or **DOM**.
4. Follow the interactive prompts for the chosen mode (details below).
5. Scan results are displayed in a table along with a summary verdict.

### Reflected Mode

Prompts:
- Target URL
- Method (`GET`/`POST`)
- Parameter to test
- Cookie (optional)
- Payload category to use
- Callback URL / Redirect URL (if the chosen category requires it)

The tool sends each payload through the given parameter, then checks whether it is reflected back in the response and in which context (e.g. inside an HTML attribute or a `<script>` block), along with a suggested breakout payload.

### Stored Mode

Prompts:
- Submit URL (the endpoint that stores the data, e.g. a comment form)
- Submit method (`POST`/`GET`) and the field/param name
- Trigger URL (the page that displays the stored data, e.g. a comment list page)
- Cookie (optional, for session)
- Payload category

Flow: submit the payload to `submit_url` → wait briefly → GET `trigger_url` → check whether the payload appears on the trigger page.

### DOM Mode

Requires `playwright` plus an installed Chromium browser. Prompts:
- Target URL
- Parameter name (also used as the `#fragment`)
- Cookie (optional)
- Payload category

Each payload is opened in a headless browser; the tool listens for `alert()`/`confirm()`/`prompt()` dialogs and console errors to detect JavaScript execution.

## Notes on Callback & Redirect

Some payload categories use placeholders that are automatically substituted during a scan:
- `{CB}` → replaced with the **Callback URL** you provide (used by `Cookie Stealer` and `Keylogger`, typically pointing to a listener/webhook you control, such as Burp Collaborator, webhook.site, or your own server).
- `{RD}` → replaced with the **Redirect URL** (used by the `Redirect` category).

## Disclaimer

This project is built for educational purposes and legitimate security testing (e.g. in your own lab, CTFs, or pentests/bug bounties with written authorization). The author is not responsible for any misuse of this tool against systems you do not own or do not have permission to test.
