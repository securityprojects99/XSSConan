# XSSConan — Advanced XSS Scanner

<p align="center">
  <img src="https://img.shields.io/badge/python-3.8%2B-ffbd2e?style=flat-square" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/interface-CLI-39d353?style=flat-square" alt="CLI Tool">
  <img src="https://img.shields.io/badge/mode-Reflected%20%7C%20Stored%20%7C%20DOM-e3b341?style=flat-square" alt="Modes">
  <img src="https://img.shields.io/badge/Playwright-opsional-8b949e?style=flat-square" alt="Playwright opsional">
  <img src="https://img.shields.io/badge/pemakaian-hanya%20pengujian%20berizin-ff5f56?style=flat-square" alt="Hanya untuk pengujian berizin">
</p>

<p align="center">
  <a href="README.md">🇬🇧 English</a> &nbsp;|&nbsp; 🇮🇩 Bahasa Indonesia (file ini)
</p>

---

# XSSConan — Advanced XSS Scanner v4.0

CLI interaktif berbasis Python untuk membantu pengujian kerentanan **Cross-Site Scripting (XSS)** — mendukung mode **Reflected**, **Stored**, dan **DOM**. Tampilan terminal dibangun dengan `rich` dan `InquirerPy` sehingga menu, tabel hasil, dan progress bar ditampilkan secara interaktif.

> ⚠️ **Peringatan**: Tool ini hanya untuk pengujian pada sistem milik sendiri atau target yang kamu punya izin tertulis untuk mengujinya (lab, CTF, program bug bounty yang mengizinkan). Jangan gunakan pada website publik tanpa izin. Segala penyalahgunaan sepenuhnya tanggung jawab pengguna.

## Fitur

- **Reflected XSS**
  - Mengirim payload ke parameter GET/POST dan mengecek apakah payload tercermin di respons.
  - Analisis konteks refleksi otomatis (HTML body, atribut HTML, blok `<script>`, string JS, dll).
  - Saran payload "breakout" sesuai konteks yang terdeteksi.
- **Stored XSS**
  - Mengirim (submit) payload ke endpoint penyimpanan, lalu melakukan GET ke halaman trigger untuk mengecek apakah payload tersimpan dan tampil kembali.
- **DOM XSS** (opsional, butuh Playwright)
  - Membuka URL target di browser headless (Chromium) dengan payload disisipkan di parameter query dan `#fragment`.
  - Mendeteksi eksekusi `alert()`/dialog serta error di console browser.
- **Koleksi payload siap pakai**, dikelompokkan per kategori:
  - `Basic Alert` — payload `alert()` klasik untuk deteksi cepat.
  - `Cookie Stealer` — payload yang mengirim `document.cookie` ke callback URL (perlu `{CB}`).
  - `Keylogger` — payload yang merekam keystroke ke callback URL (perlu `{CB}`).
  - `Redirect` — payload yang mengarahkan korban ke URL lain (perlu `{RD}`).
  - `Polyglot` — payload yang berjalan di banyak konteks sekaligus.
  - `WAF bypass` — payload dengan teknik obfuskasi/encoding untuk mencoba melewati filter/WAF.
- Dukungan **custom cookie** untuk request yang butuh sesi login.
- Tampilan hasil dalam bentuk tabel (`rich.table`) lengkap dengan status code, status refleksi/stored/DOM, dan konteks.

## Requirements

- Python 3.8+
- Dependensi wajib (tercantum di `requirements.txt`):
```
requests
rich
InquirerPy
```
- Dependensi opsional (hanya untuk mode DOM XSS):
```
playwright
```
  lalu instal browser-nya:
  ```bash
  python -m playwright install chromium
```

Di Termux, instalasi Chromium bisa berat/gagal. Jika demikian, jalankan mode DOM di PC/VPS.

Instalasi

Setup cepat (disarankan)

1. Clone repository dan masuk ke foldernya:
   ```bash
   git clone https://github.com/securityprojects99/XSSConan.git
   cd XSSConan
   ```
2. Pastikan xssconan.py, requirements.txt, dan setup.py ada di folder yang sama.
3. Jalankan installer:
   ```bash
   python setup.py
   ```
   Installer akan:
   · Menginstal dependensi dari requirements.txt ke Python global.
   · Jika gagal, otomatis membuat .venv/ dan menginstal di dalamnya.
   · Menambahkan alias xssconan ke ~/.bashrc / ~/.zshrc (sesuai $SHELL).
4. Aktifkan alias (sekali saja):
   ```bash
   source ~/.bashrc      # atau ~/.zshrc
   ```
   Atau cukup buka terminal baru.
5. Jalankan dari mana saja:
   ```bash
   xssconan
   ```

Instal manual (alternatif)

```bash
git clone https://github.com/securityprojects99/XSSConan.git
cd XSSConan
pip install -r requirements.txt
python xssconan.py
```

Opsional — mode DOM XSS (Playwright)

```bash
pip install playwright
python -m playwright install chromium
```

Jika installer memakai venv:

```bash
.venv/bin/python -m playwright install chromium
```

Cara Menjalankan

```bash
xssconan
```

Jika alias belum aktif, jalankan langsung python xssconan.py.

Alur penggunaan:

1. Baca dan setujui peringatan penggunaan (wajib, tool akan keluar jika ditolak).
2. Pilih "Start XSS Scan" dari menu utama.
3. Pilih salah satu mode: Reflected, Stored, atau DOM.
4. Ikuti prompt interaktif sesuai mode yang dipilih (lihat detail di bawah).
5. Hasil scan ditampilkan dalam tabel beserta ringkasan statusnya.

Mode Reflected

Input yang diminta:

· URL target
· Method (GET/POST)
· Nama parameter yang diuji
· Cookie (opsional)
· Kategori payload yang ingin dipakai
· Callback URL / Redirect URL (jika kategori payload membutuhkannya)

Tool akan mengirim tiap payload ke parameter tersebut, lalu mengecek apakah payload muncul kembali di respons dan di konteks apa (misalnya di dalam atribut HTML atau blok <script>), sekaligus memberi saran payload breakout.

Mode Stored

Input yang diminta:

· Submit URL (endpoint yang menyimpan data, misal form komentar)
· Submit method (POST/GET) dan nama field/param
· Trigger URL (halaman yang menampilkan data tersimpan, misal halaman daftar komentar)
· Cookie (opsional, untuk sesi)
· Kategori payload

Alurnya: submit payload ke submit_url → tunggu sebentar → GET trigger_url → cek apakah payload muncul di halaman trigger.

Mode DOM

Membutuhkan playwright + Chromium terinstal. Input yang diminta:

· URL target
· Nama parameter (dipakai juga sebagai #fragment)
· Cookie (opsional)
· Kategori payload

Tiap payload dibuka di browser headless; tool mendengarkan dialog alert()/confirm()/prompt() dan error console untuk mendeteksi eksekusi JavaScript.

Catatan Callback & Redirect

Beberapa kategori payload memakai placeholder yang akan digantikan otomatis saat scan:

· {CB} → diganti dengan Callback URL yang kamu masukkan (dipakai pada Cookie Stealer dan Keylogger, biasanya mengarah ke listener/webhook milikmu sendiri seperti Burp Collaborator, webhook.site, atau server sendiri).
· {RD} → diganti dengan Redirect URL (dipakai pada kategori Redirect).

Uninstall

Hapus blok alias dari ~/.bashrc atau ~/.zshrc:

```bash
# >>> XSSConan alias >>>
alias xssconan='...'
# <<< XSSConan alias <<<
```

Hapus venv (jika dibuat saat setup):

```bash
rm -rf .venv
```

Troubleshooting

Masalah Solusi
xssconan: command not found Jalankan source ~/.bashrc atau buka terminal baru
pip install gagal (PEP 668) Setup.py otomatis fallback ke venv — cukup jalankan python setup.py ulang
Mode DOM error playwright not found pip install playwright && python -m playwright install chromium
Instal di Termux gagal (Chromium) Jalankan mode DOM di PC/VPS

Disclaimer

Proyek ini dibuat untuk tujuan edukasi dan pengujian keamanan yang sah (misalnya di lingkungan lab sendiri, CTF, atau pentest/bug bounty dengan izin tertulis). Penulis tidak bertanggung jawab atas penyalahgunaan tool ini pada sistem yang bukan milik sendiri atau tanpa izin.
