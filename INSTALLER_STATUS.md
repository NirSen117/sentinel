# Sentinel V1.2.7 installer and release status

Updated 2026-12-11. Release target: Sentinel V1.2.7 (1.2.7).

## Windows artifacts

- PyInstaller folder: `dist/Sentinel/`
- Executable: `dist/Sentinel/Sentinel.exe`
- Installer: `dist/Sentinel-Setup-x64.exe`
- Source plus installer archive: `dist/Sentinel-V1.2.7-Project.zip`
- Versioned release directory: `release/V1.2.7/`
- Runtime self-check: `%LOCALAPPDATA%/Sentinel/logs/runtime-self-test.json`

The earlier V1.2.7 folder passed its frozen runtime self-check (14/14 imports), and its installer/archive were generated successfully. A follow-up V1.2.7 runtime-reliability patch has since passed 59 tests; rebuild the folder, installer, and archive before installing this update.

Live capture on the user's selected interface has not been exercised in this build environment. The user will perform the install and live-analysis check; Npcap and Windows capture permissions are still required.

See `RELEASE_VERIFICATION.md` for the verification record and known limits. V1.2.5 and earlier artifacts remain in their historical release folders.
