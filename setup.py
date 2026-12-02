#!/usr/bin/env python3
"""
XSSConan Setup Script
---------------------
- Install dependencies dari requirements.txt
- Jika gagal -> buat venv, install ulang di venv
- Simpan alias `xssconan` ke ~/.bashrc / ~/.zshrc
- Setelah setup, jalankan `xssconan` dari mana saja
"""

import os
import sys
import subprocess
import platform
from pathlib import Path

# ============================================================
# Konfigurasi
# ============================================================
PROJECT_DIR = Path(__file__).resolve().parent
SCRIPT_PATH = PROJECT_DIR / "xssconan.py"
REQUIREMENTS = PROJECT_DIR / "requirements.txt"
VENV_DIR = PROJECT_DIR / ".venv"
ALIAS_NAME = "xssconan"

# Warna ANSI (biar output enak dilihat)
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"


def log(msg, color=RESET):
    print(f"{color}{msg}{RESET}")


def banner():
    print(f"""{CYAN}{BOLD}
    ╔══════════════════════════════════════════╗
    ║        XSSConan Setup v4.0               ║
    ║   Advanced XSS Scanner Installer         ║
    ╚══════════════════════════════════════════╝
    {RESET}""")


# ============================================================
# Deteksi Shell
# ============================================================
def detect_shell_rc():
    shell = os.environ.get("SHELL", "")
    home = Path.home()

    if "zsh" in shell:
        return home / ".zshrc", "zsh"
    elif "bash" in shell:
        rc = home / ".bashrc"
        if platform.system() == "Darwin":  # macOS pakai .bash_profile
            bp = home / ".bash_profile"
            if bp.exists():
                return bp, "bash"
        return rc, "bash"
    else:
        # Fallback ke .bashrc
        return home / ".bashrc", "unknown"


# ============================================================
# Helper: jalankan command
# ============================================================
def run(cmd, cwd=None):
    """Jalankan command, kembalikan (success, output)."""
    try:
        result = subprocess.run(
            cmd,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        return result.returncode == 0, result.stdout.strip()
    except FileNotFoundError:
        return False, f"Command not found: {cmd[0]}"
    except Exception as e:
        return False, str(e)


# ============================================================
# Cek pip & requirements
# ============================================================
def ensure_requirements():
    if not REQUIREMENTS.exists():
        log(f"[!] requirements.txt tidak ditemukan, membuat default...", YELLOW)
        REQUIREMENTS.write_text(
            "requests\nrich\nInquirerPy\n"
        )
    log(f"[+] requirements.txt: {REQUIREMENTS}", GREEN)


def pip_install(python_exe, args):
    """Coba install dengan python -m pip. Kembalikan True jika sukses."""
    cmd = [python_exe, "-m", "pip", "install"] + args
    log(f"[*] Menjalankan: {' '.join(cmd)}", CYAN)
    ok, out = run(cmd)
    if not ok:
        # Coba --user sebagai fallback kedua
        log(f"[!] Gagal. Mencoba dengan --user...", YELLOW)
        cmd_user = cmd + ["--user"]
        ok, out = run(cmd_user)
    if not ok:
        log(out[-1000:], RED)
    return ok


# ============================================================
# Mode 1: install langsung ke Python global
# ============================================================
def install_global():
    log("\n[1/3] Mencoba install dependencies ke Python global...", BOLD)
    ok = pip_install(sys.executable, ["-r", str(REQUIREMENTS)])
    if ok:
        log("[+] Dependencies berhasil diinstall di Python global.", GREEN)
        return sys.executable, None  # None = tidak pakai venv
    log("[!] Install global gagal. Beralih ke venv...", YELLOW)
    return None, None


# ============================================================
# Mode 2: buat venv & install di dalamnya
# ============================================================
def install_venv():
    log("\n[2/3] Membuat virtual environment...", BOLD)

    if VENV_DIR.exists():
        log(f"[*] Venv sudah ada di {VENV_DIR}, menghapus ulang...", YELLOW)
        import shutil
        shutil.rmtree(VENV_DIR, ignore_errors=True)

    ok, out = run([sys.executable, "-m", "venv", str(VENV_DIR)])
    if not ok:
        log(f"[✗] Gagal membuat venv: {out}", RED)
        return None

    # Path python di dalam venv
    if platform.system() == "Windows":
        venv_python = VENV_DIR / "Scripts" / "python.exe"
    else:
        venv_python = VENV_DIR / "bin" / "python"

    if not venv_python.exists():
        log("[✗] Python venv tidak ditemukan setelah pembuatan venv.", RED)
        return None

    log(f"[+] Venv dibuat: {VENV_DIR}", GREEN)
    log("[*] Menginstall dependencies di venv...", CYAN)

    # Upgrade pip dulu
    run([str(venv_python), "-m", "pip", "install", "--upgrade", "pip"])

    ok = pip_install(str(venv_python), ["-r", str(REQUIREMENTS)])
    if not ok:
        log("[✗] Install dependencies di venv juga gagal. Cek koneksi internet / pip.", RED)
        return None

    log("[+] Dependencies berhasil diinstall di venv.", GREEN)
    return str(venv_python)


# ============================================================
# Mode 3: tambahkan alias ke rc file
# ============================================================
def add_alias(python_exe, use_venv):
    log("\n[3/3] Menambahkan alias ke shell config...", BOLD)
    rc_file, shell_name = detect_shell_rc()

    log(f"[*] Shell terdeteksi : {shell_name}", CYAN)
    log(f"[*] File config      : {rc_file}", CYAN)

    # Buat command alias
    if use_venv:
        # Pakai venv python
        alias_cmd = f"alias {ALIAS_NAME}='{python_exe} {SCRIPT_PATH}'"
    else:
        alias_cmd = f"alias {ALIAS_NAME}='{python_exe} {SCRIPT_PATH}'"

    # Marker untuk deteksi duplikat
    marker = f"# >>> XSSConan alias >>>"
    end_marker = f"# <<< XSSConan alias <<<"

    # Baca isi file
    try:
        content = rc_file.read_text() if rc_file.exists() else ""
    except Exception as e:
        log(f"[!] Tidak bisa membaca {rc_file}: {e}", YELLOW)
        content = ""

    # Hapus blok lama jika ada (idempotent)
    if marker in content:
        log("[*] Blok alias lama ditemukan, mengganti...", YELLOW)
        before = content.split(marker)[0]
        after_parts = content.split(end_marker)
        after = after_parts[1] if len(after_parts) > 1 else ""
        content = before + after

    block = (
        f"\n{marker}\n"
        f"{alias_cmd}\n"
        f"{end_marker}\n"
    )

    try:
        with open(rc_file, "a") as f:
            f.write(block)
        log(f"[+] Alias ditambahkan ke {rc_file}", GREEN)
    except Exception as e:
        log(f"[✗] Gagal menulis ke {rc_file}: {e}", RED)
        log(f"    Tambahkan manual baris berikut:\n    {alias_cmd}", YELLOW)
        return False

    return True


# ============================================================
# Main
# ============================================================
def main():
    banner()

    # Validasi script utama
    if not SCRIPT_PATH.exists():
        log(f"[✗] File utama tidak ditemukan: {SCRIPT_PATH}", RED)
        log("    Pastikan setup.py berada di folder yang sama dengan xssconan.py", YELLOW)
        sys.exit(1)

    log(f"[+] Project dir : {PROJECT_DIR}", GREEN)
    log(f"[+] Script      : {SCRIPT_PATH.name}", GREEN)
    log(f"[+] Python      : {sys.version.split()[0]} ({sys.executable})", GREEN)

    ensure_requirements()

    # --- Step 1: coba install global ---
    python_exe, _ = install_global()
    use_venv = False

    # --- Step 2: fallback ke venv ---
    if python_exe is None:
        python_exe = install_venv()
        use_venv = True
        if python_exe is None:
            log("\n[✗] Setup gagal: tidak bisa install dependencies.", RED)
            log("    Coba manual:  pip install -r requirements.txt", YELLOW)
            sys.exit(1)

    # --- Step 3: alias ---
    alias_ok = add_alias(python_exe, use_venv)

    # --- Ringkasan ---
    log("\n" + "=" * 50, BOLD)
    log("  SETUP SELESAI", GREEN + BOLD)
    log("=" * 50, BOLD)
    if alias_ok:
        shell_name = detect_shell_rc()[1]
        rc_name = detect_shell_rc()[0].name
        log(f"\n  Jalankan perintah berikut untuk mengaktifkan alias:", CYAN)
        log(f"      source ~/{rc_name}", YELLOW + BOLD)
        log(f"  atau buka terminal baru.", YELLOW)
        log(f"\n  Setelah itu jalankan dari mana saja:", CYAN)
        log(f"      {ALIAS_NAME}", GREEN + BOLD)
    else:
        log(f"\n  Alias gagal ditambahkan. Jalankan manual:", YELLOW)
        log(f"      {python_exe} {SCRIPT_PATH}", YELLOW)

    if use_venv:
        log(f"\n  (Menggunakan venv di: {VENV_DIR})", CYAN)

    log("")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        log("\n[!] Dibatalkan oleh user.", YELLOW)
        sys.exit(130)