# Sentinel V1.2.7 installation guide

## Windows desktop

Run `Sentinel-Setup-x64.exe` for the per-user installation, or run `dist/Sentinel/Sentinel.exe` from the complete portable folder. The installer creates Start Menu and desktop shortcuts and includes the Python, Qt, model, and explainability runtimes. Keep the writable event database, reports, and logs under `%LOCALAPPDATA%\Sentinel`; these are separate from program files.

Windows packet capture requires supported Npcap and appropriate capture permissions. Install Npcap separately, keep legacy WinPcap compatibility disabled, select the actual adapter under **Live Network Monitoring**, and confirm authorization before starting capture. If capture fails, Sentinel reports the worker error. No packet values are generated as a fallback.

To build from source on Windows, install Python 3.12 as described in `BUILD_INSTRUCTIONS.md` and run `scripts/build_executable.bat`. The project has been built with Python 3.15.2 in the maintainer environment; this does not certify every Python version listed in the build instructions.

## Linux

No V1.2.7 Debian package is included. Build `installers/linux/build_deb.sh` on a Linux amd64 host, then validate package installation, service operation, and removal on the intended distribution before deployment. Do not copy the Windows executable to Linux.

## Live operation

Use **Live Analysis** for monitoring controls and the throughput overview. Select and authorize a real network adapter under **Live Network Monitoring**. The chart remains empty before real capture progress arrives. NIDS model scoring remains gated from live packet flows until training-feature parity is demonstrated. See `MODEL_INTEGRATION_GUIDE.md` for the separate CICIDS and MalMem data contracts.
