#!/usr/bin/env python3
"""
XSSConan Setup Script
- Install dependencies from requirements.txt
- If it fails -> create a venv and install inside it
- Add `xssconan` alias to ~/.bashrc / ~/.zshrc
"""

import os
import sys
import shutil
import platform
import subprocess
from datetime import datetime
from pathlib import Path

# ============================================================
# Rich (fallback to plain print if not installed yet)
# ============================================================
try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.text import Text
    from rich.align import Align
    from rich.rule import Rule
    from rich import box
    console = Console()
    HAS_RICH = True
except ImportError:
    HAS_RICH = False

    class _FakeConsole:
        def print(self, *a, **k):
            for x in a:
                print(x)
    console = _FakeConsole()


# ============================================================
# Config
# ============================================================
PROJECT_DIR  = Path(__file__).resolve().parent
SCRIPT_PATH  = PROJECT_DIR / "xssconan.py"
REQUIREMENTS = PROJECT_DIR / "requirements.txt"
VENV_DIR     = PROJECT_DIR / ".venv"
ALIAS_NAME   = "xssconan"

# ============================================================
# Banner
# ============================================================
ASCII_BANNER = r"""
 _  _ ___ ___   ___ ___  _  _   _   _  _
| || / __/ __| / __/ _ \| \| | /_\ | \| |
| __ \__ \__ \| (_| (_) | .` |/ _ \| .` |
|_||_|___/___/ \___\___/|_|\_/_/ \_\_|\_|
"""

SUBTITLE = "Setup & Installer v4.0 (auto venv fallback + shell alias)"


def show_banner():
    if HAS_RICH:
        banner_text = Text(ASCII_BANNER, style="bold cyan", justify="center")
        subtitle    = Text(SUBTITLE, style="bold magenta", justify="center")
        panel = Panel(
            Align.center(banner_text + subtitle),
            border_style="bold cyan",
            box=box.ASCII,
            padding=(0, 1),
            title="[bold yellow]XSS SCANNER SETUP[/]",
            subtitle="[dim]v4.0 - Made By SecurityProject99[/]",
        )
        console.print(panel)
    else:
        print(ASCII_BANNER)
        print(SUBTITLE)
        print("=" * 50)


def show_time():
    now = datetime.now().strftime("%A, %d %B %Y  |  %H:%M:%S")
    if HAS_RICH:
        text = Text(f"[TIME] {now}", justify="center", style="bold white")
        console.print(Panel(text, border_style="bold yellow", box=box.ASCII))
    else:
        print(f"[TIME] {now}")


def log(msg, style="bold white"):
    if HAS_RICH:
        console.print(f"[{style}]{msg}[/]")
    else:
        print(msg)


def log_ok(msg):
    log(f"[+] {msg}", "bold green")


def log_warn(msg):
    log(f"[!] {msg}", "bold yellow")


def log_err(msg):
    log(f"[x] {msg}", "bold red")


def log_info(msg):
    log(f"[*] {msg}", "bold cyan")


# ============================================================
# Shell detection
# ============================================================
def detect_shell_rc():
    shell = os.environ.get("SHELL", "")
    home = Path.home()

    if "zsh" in shell:
        return home / ".zshrc", "zsh"
    elif "bash" in shell:
        rc = home / ".bashrc"
        if platform.system() == "Darwin":
            bp = home / ".bash_profile"
            if bp.exists():
                return bp, "bash"
        return rc, "bash"
    return home / ".bashrc", "unknown"


# ============================================================
# Helper: subprocess
# ============================================================
def run(cmd, cwd=None):
    try:
        result = subprocess.run(
            cmd, cwd=cwd,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        return result.returncode == 0, result.stdout.strip()
    except FileNotFoundError:
        return False, f"Command not found: {cmd[0]}"
    except Exception as e:
        return False, str(e)


# ============================================================
# Requirements
# ============================================================
def ensure_requirements():
    if not REQUIREMENTS.exists():
        log_warn("requirements.txt not found, creating default...")
        REQUIREMENTS.write_text("requests>=2.28.0\nrich>=13.0.0\nInquirerPy>=0.3.4\n")
    log_ok(f"requirements.txt: {REQUIREMENTS}")


def pip_install(python_exe, args):
    cmd = [python_exe, "-m", "pip", "install"] + args
    log_info(f"Running: {' '.join(cmd)}")
    ok, out = run(cmd)
    if not ok:
        log_warn("Failed. Retrying with --user...")
        ok, out = run(cmd + ["--user"])
    if not ok:
        log_err(out[-800:])
    return ok


# ============================================================
# Step 1: install globally
# ============================================================
def install_global():
    if HAS_RICH:
        console.print(Rule("[bold cyan]STEP 1/3 - Install dependencies (global)[/]", style="cyan"))
    else:
        print("STEP 1/3 - Install dependencies (global)")

    ok = pip_install(sys.executable, ["-r", str(REQUIREMENTS)])
    if ok:
        log_ok("Dependencies installed in global Python.")
        return sys.executable
    log_warn("Global install failed. Falling back to venv...")
    return None


# ============================================================
# Step 2: fallback to venv
# ============================================================
def install_venv():
    if HAS_RICH:
        console.print(Rule("[bold magenta]STEP 2/3 - Creating virtual environment[/]", style="magenta"))
    else:
        print("STEP 2/3 - Creating virtual environment")

    if VENV_DIR.exists():
        log_warn(f"Existing venv found at {VENV_DIR}, removing...")
        shutil.rmtree(VENV_DIR, ignore_errors=True)

    ok, out = run([sys.executable, "-m", "venv", str(VENV_DIR)])
    if not ok:
        log_err(f"Failed to create venv: {out}")
        return None

    venv_python = (VENV_DIR / "Scripts" / "python.exe"
                   if platform.system() == "Windows"
                   else VENV_DIR / "bin" / "python")

    if not venv_python.exists():
        log_err("Venv python not found after creation.")
        return None

    log_ok(f"Venv created: {VENV_DIR}")
    log_info("Upgrading pip & installing dependencies inside venv...")
    run([str(venv_python), "-m", "pip", "install", "--upgrade", "pip"])

    ok = pip_install(str(venv_python), ["-r", str(REQUIREMENTS)])
    if not ok:
        log_err("Installing dependencies inside venv also failed. Check network/pip.")
        return None

    log_ok("Dependencies installed inside venv.")
    return str(venv_python)


# ============================================================
# Step 3: add alias to shell rc
# ============================================================
def add_alias(python_exe):
    if HAS_RICH:
        console.print(Rule("[bold yellow]STEP 3/3 - Adding alias to shell[/]", style="yellow"))
    else:
        print("STEP 3/3 - Adding alias to shell")

    rc_file, shell_name = detect_shell_rc()
    log_info(f"Detected shell   : {shell_name}")
    log_info(f"Config file      : {rc_file}")

    alias_cmd = f"alias {ALIAS_NAME}='{python_exe} {SCRIPT_PATH}'"
    marker     = "# >>> XSSConan alias >>>"
    end_marker = "# <<< XSSConan alias <<<"

    try:
        content = rc_file.read_text() if rc_file.exists() else ""
    except Exception as e:
        log_warn(f"Cannot read {rc_file}: {e}")
        content = ""

    if marker in content:
        log_warn("Existing alias block found, replacing...")
        before = content.split(marker)[0]
        after_parts = content.split(end_marker)
        after = after_parts[1] if len(after_parts) > 1 else ""
        content = before + after

    block = f"\n{marker}\n{alias_cmd}\n{end_marker}\n"

    try:
        with open(rc_file, "a") as f:
            f.write(block)
        log_ok(f"Alias added to {rc_file}")
        return True
    except Exception as e:
        log_err(f"Failed to write to {rc_file}: {e}")
        log_warn(f"Add the following line manually:\n    {alias_cmd}")
        return False


# ============================================================
# Summary
# ============================================================
def show_summary(alias_ok, use_venv, python_exe):
    if HAS_RICH:
        console.print()
        console.print(Rule("[bold green]SETUP COMPLETE[/]", style="green"))

        if alias_ok:
            rc_name = detect_shell_rc()[0].name
            body = Text.from_markup(
                f"[bold white]Activate the alias (once only):[/]\n"
                f"  [bold yellow]source ~/{rc_name}[/]\n"
                f"  [dim]or simply open a new terminal[/]\n\n"
                f"[bold white]Then run it from anywhere:[/]\n"
                f"  [bold green]{ALIAS_NAME}[/]\n"
            )
            if use_venv:
                body.append(f"\n[dim](using venv: {VENV_DIR})[/]", style="")
            console.print(Panel(
                body, border_style="bold green", box=box.ASCII,
                title="[bold green]NEXT STEPS[/]", padding=(1, 2),
            ))
        else:
            console.print(Panel(
                Text.from_markup(
                    f"[bold yellow]Alias could not be added. Run manually:[/]\n\n"
                    f"  [bold cyan]{python_exe} {SCRIPT_PATH}[/]"
                ),
                border_style="bold yellow", box=box.ASCII,
                title="[bold yellow]MANUAL RUN[/]",
            ))
    else:
        print("SETUP COMPLETE")
        if alias_ok:
            rc_name = detect_shell_rc()[0].name
            print(f"Run: source ~/{rc_name}  (or open a new terminal)")
            print(f"Then use: {ALIAS_NAME}")
        else:
            print(f"Run manually: {python_exe} {SCRIPT_PATH}")


# ============================================================
# Main
# ============================================================
def main():
    show_banner()
    show_time()

    if not SCRIPT_PATH.exists():
        log_err(f"Main script not found: {SCRIPT_PATH}")
        log_warn("Make sure setup.py is in the same folder as xssconan.py")
        sys.exit(1)

    log_info(f"Project dir : {PROJECT_DIR}")
    log_info(f"Script      : {SCRIPT_PATH.name}")
    log_info(f"Python      : {sys.version.split()[0]} ({sys.executable})")
    console.print()

    ensure_requirements()

    # Step 1
    python_exe = install_global()
    use_venv = False

    # Step 2
    if python_exe is None:
        python_exe = install_venv()
        use_venv = True
        if python_exe is None:
            log_err("Setup failed: dependencies could not be installed.")
            log_warn("Try manually:  pip install -r requirements.txt")
            sys.exit(1)

    # Step 3
    alias_ok = add_alias(python_exe)

    # Summary
    show_summary(alias_ok, use_venv, python_exe)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        log_err("Cancelled by user.")
        sys.exit(130)
