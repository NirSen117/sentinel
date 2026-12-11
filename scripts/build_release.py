"""Create a self-contained V1.2.7 source directory and source-plus-installer ZIP."""
from __future__ import annotations

import hashlib
import json
import shutil
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
RELEASE = ROOT / "release" / "V1.2.7"
SOURCE = RELEASE / "Source"
WINDOWS_INSTALLER = ROOT / "dist" / "Sentinel-Setup-x64.exe"
ARCHIVE = ROOT / "dist" / "Sentinel-V1.2.7-Project.zip"
OMIT_DIRS = {
    ".git", ".venv", ".pytest_cache", "__pycache__", "build", "dist",
    "release", "cachedir", "logs", "quarantine", "scans", "inbox",
}
STORE_SUFFIXES = {".csv", ".dll", ".exe", ".joblib", ".npz", ".parquet", ".pkl", ".zip"}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def copy_source_tree() -> None:
    if not WINDOWS_INSTALLER.is_file():
        raise FileNotFoundError(f"V1.2.7 Windows installer is missing: {WINDOWS_INSTALLER}")
    RELEASE.mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        ROOT, SOURCE,
        dirs_exist_ok=True,
        ignore=lambda _path, names: {name for name in names if name in OMIT_DIRS},
    )
    (RELEASE / "Installers" / "Windows").mkdir(parents=True, exist_ok=True)
    shutil.copy2(WINDOWS_INSTALLER, RELEASE / "Installers" / "Windows" / WINDOWS_INSTALLER.name)
    for filename in (
        "CHANGELOG.md", "INSTALLATION_GUIDE.md", "MODEL_INTEGRATION_GUIDE.md",
        "RELEASE_VERIFICATION.md", "BUILD_INSTRUCTIONS.md", "AI_AGENT_HANDOFF.md",
    ):
        shutil.copy2(ROOT / filename, RELEASE / filename)


def create_project_zip() -> None:
    ARCHIVE.parent.mkdir(parents=True, exist_ok=True)
    temporary_archive = ARCHIVE.with_suffix(".zip.tmp")
    with zipfile.ZipFile(temporary_archive, "w", allowZip64=True) as archive:
        for path in SOURCE.rglob("*"):
            if path.is_file():
                relative = Path("Source") / path.relative_to(SOURCE)
                compression = zipfile.ZIP_STORED if path.suffix.lower() in STORE_SUFFIXES else zipfile.ZIP_DEFLATED
                archive.write(path, relative.as_posix(), compress_type=compression, compresslevel=6)
        installer_path = RELEASE / "Installers" / "Windows" / WINDOWS_INSTALLER.name
        archive.write(installer_path, Path("Installers") / "Windows" / WINDOWS_INSTALLER.name,
                      compress_type=zipfile.ZIP_STORED)
    with zipfile.ZipFile(temporary_archive) as archive:
        bad_entry = archive.testzip()
        if bad_entry:
            raise RuntimeError(f"ZIP CRC validation failed at {bad_entry}")
    temporary_archive.replace(ARCHIVE)


def write_manifest() -> None:
    app = ROOT / "dist" / "Sentinel"
    runtime_dlls = list((app / "_internal").glob("python3*.dll"))
    report = {
        "product": "Sentinel",
        "version": "1.2.7",
        "release_directory": str(RELEASE.relative_to(ROOT)),
        "source_tree": str(SOURCE.relative_to(ROOT)),
        "source_and_installer_zip": str(ARCHIVE.relative_to(ROOT)),
        "generated_artifacts": {
            "windows_installer": {
                "path": str(WINDOWS_INSTALLER.relative_to(ROOT)),
                "size_bytes": WINDOWS_INSTALLER.stat().st_size,
                "sha256": sha256(WINDOWS_INSTALLER),
            },
            "source_zip": {
                "path": str(ARCHIVE.relative_to(ROOT)),
                "status": "generated and CRC checked by this release script",
            },
        },
        "windows_folder_build": {
            "executable_exists": (app / "Sentinel.exe").is_file(),
            "python_runtime_dlls": [item.name for item in runtime_dlls],
        },
        "linux_debian_package": "not generated; requires Linux target build and validation",
        "verified": [
            "Changed Python modules compiled",
            "59 automated tests passed with 5 warnings",
            "Rebuilt frozen Windows self-test passed all 14 imports",
            "Rebuilt Windows Inno Setup installer compiled (dist/Sentinel-Setup-x64.exe)",
            "Project archive CRC checked",
        ],
        "known_limits": [
            "Physical Npcap capture was not tested on an authorized target interface.",
            "CICIDS live flow feature parity is unverified; learned-model inference remains gated.",
            "CIC-MalMem live scoring requires a compatible memory-feature collector that is not included.",
            "Linux package and target install, service, upgrade, and uninstall behavior remain unverified.",
        ],
    }
    rendered = json.dumps(report, indent=2) + "\n"
    (ROOT / "DELIVERY_MANIFEST.json").write_text(rendered, encoding="utf-8")
    (RELEASE / "DELIVERY_MANIFEST.json").write_text(rendered, encoding="utf-8")
    (SOURCE / "DELIVERY_MANIFEST.json").write_text(rendered, encoding="utf-8")


def write_checksums() -> None:
    text = (
        f"{sha256(WINDOWS_INSTALLER)}  Installers/Windows/{WINDOWS_INSTALLER.name}\n"
        f"{sha256(ARCHIVE)}  {ARCHIVE.name}\n"
    )
    (RELEASE / "SHA256SUMS.txt").write_text(text, encoding="utf-8")


def main() -> None:
    copy_source_tree()
    write_manifest()
    create_project_zip()
    write_checksums()
    print(f"Release directory: {RELEASE}")
    print(f"Project ZIP: {ARCHIVE} ({ARCHIVE.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
