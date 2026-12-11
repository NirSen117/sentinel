# Sentinel Desktop & Server Installation and Launch Guide

Sentinel packages both **CICIDS2017** network intrusion models and **CIC-MalMem-2022** malware memory models into an installable application for **Windows Desktop/Server** and **Linux Desktop/Server**.

> **Operational scope:** Sentinel scores exported network-flow and memory-feature CSV files (manually via UI/API/CLI or automatically via its background watch-folder scanner). It does not install kernel drivers, intercept live packets, or kill processes automatically.

---

## 1. Quick Launch (No Installation)

### Windows
Double-click `install_and_run_sentinel.bat` in the repository root, or run:
```bat
install_and_run_sentinel.bat            :: Desktop App (UI + tray + folder scanner)
install_and_run_sentinel.bat --server   :: Headless UI (:8501) + API (:8000) + folder scanner
install_and_run_sentinel.bat --api      :: REST API only (:8000)
install_and_run_sentinel.bat --agent    :: Watch-folder scanner only
install_and_run_sentinel.bat --test     :: Compile check + pytest
```

### Linux / macOS
```bash
chmod +x install_and_run_sentinel.sh SentinelModular/start_local.sh SentinelModular/launch_sentinel.sh
./install_and_run_sentinel.sh            # Desktop App
./install_and_run_sentinel.sh --server   # Headless UI + API + folder scanner
./install_and_run_sentinel.sh --test     # Compile check + pytest
```

---

## 2. Install Like an Antivirus / Endpoint App

### Windows Desktop PC or Windows Server
Run `SentinelModular\installers\windows\install_windows.bat`:
- **Desktop PC (`--desktop`):** Installs to `%LOCALAPPDATA%\Programs\Sentinel`, stores mutable state/quarantine/DB in `%LOCALAPPDATA%\Sentinel`, and creates **Desktop** and **Start Menu** shortcuts (`Sentinel Cyber Defence`).
- **Windows Server (run as Administrator with `--server`):** Installs to `%ProgramFiles%\Sentinel`, stores state in `%ProgramData%\Sentinel`, and registers a startup background task **`SentinelServer`** running headless UI (`:8501`), REST API (`:8000`), and watch-folder scanning. Add `--lan` to bind `0.0.0.0` (only behind firewall/TLS/auth).
- **Standalone `.exe` & GUI Setup Wizard:**
  1. Run `SentinelModular\scripts\build_executable.bat` → creates `SentinelModular\dist\Sentinel\Sentinel.exe`.
  2. Optionally compile `SentinelModular\installers\windows\sentinel_setup.iss` with Inno Setup → creates `SentinelSetup-x64.exe`.
- **Uninstall:** `SentinelModular\installers\windows\uninstall_windows.bat` (add `--purge` to delete logs/alerts).

### Linux Desktop Workstation or Linux Server
Run `SentinelModular/installers/linux/install_linux.sh`:
- **Linux Desktop (`--desktop`):** Installs to `~/.local/share/sentinel/app`, links `~/.local/bin/sentinel`, stores state in `~/.local/share/sentinel/data`, and installs an XDG menu entry (`~/.local/share/applications/sentinel.desktop`) + icon.
- **Linux Server (`sudo ./install_linux.sh --server`):** Installs to `/opt/sentinel`, stores state in `/var/lib/sentinel`, configures `/etc/sentinel/sentinel.env`, and enables & starts `systemd` service **`sentinel.service`**. Add `--lan` to bind `0.0.0.0`.
- **Standalone Linux Binary & `.deb` Package:**
  1. Run `./SentinelModular/scripts/build_executable.sh` → creates `SentinelModular/dist/Sentinel/Sentinel`.
  2. On Debian/Ubuntu, run `./SentinelModular/installers/linux/build_deb.sh` → creates `SentinelModular/dist/sentinel_2.0.0_amd64.deb`.
- **Uninstall:** `SentinelModular/installers/linux/uninstall_linux.sh` (add `--purge` to delete logs/alerts).

---

## 3. Watch-Folder Scanner & Quarantine Layout
At runtime, Sentinel separates read-only models from writable state (`SENTINEL_DATA_DIR`):
- `inbox/auto/` — drop any NIDS or MalMem CSV; schema is auto-detected
- `inbox/nids/` — NIDS 70-feature flow CSV drop zone
- `inbox/malware/` — CIC-MalMem-2022 52-feature CSV drop zone
- `scans/` — scored output CSVs
- `quarantine/` — flagged CSVs moved with `.manifest.json` metadata
- `archive/` — clean processed CSVs
- `data/sentinel_events.db` & `logs/sentinel.log` — SQLite alerts & runtime logs
