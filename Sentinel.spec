# -*- mode: python ; coding: utf-8 -*-
"""Folder-based native Windows bundle. No Streamlit or FastAPI server imports."""
from pathlib import Path
import importlib.util
import sys
from PyInstaller.utils.hooks import collect_all, collect_dynamic_libs, collect_submodules

ROOT = Path(SPECPATH).resolve()
if ROOT.is_file():
    ROOT = ROOT.parent
sys.path.insert(0, str(ROOT))
datas = [
    (str(ROOT / "assets"), "assets"),
    (str(ROOT / "outputs" / "models"), "outputs/models"),
    (str(ROOT / "outputs" / "reports"), "outputs/reports"),
    (str(ROOT / "outputs" / "CIC-MalMem-2022" / "models"), "outputs/CIC-MalMem-2022/models"),
    (str(ROOT / "outputs" / "CIC-MalMem-2022" / "metrics"), "outputs/CIC-MalMem-2022/metrics"),
    (str(ROOT / "data" / "CIC-MalMem-2022" / "processed" / "feature_schema.json"), "data/CIC-MalMem-2022/processed"),
    (str(ROOT / "data" / "CIC-MalMem-2022" / "processed" / "label_mapping.json"), "data/CIC-MalMem-2022/processed"),
    (str(ROOT / "data" / "CIC-MalMem-2022" / "processed" / "preprocessor.joblib"), "data/CIC-MalMem-2022/processed"),
    (str(ROOT / "data" / "processed" / "cicids2017_sample_100k.csv"), "data/processed"),
    (str(ROOT / "data" / "CIC-MalMem-2022" / "raw" / "Obfuscated-MalMem2022.csv"), "data/CIC-MalMem-2022/raw"),
]
# Keep the reusable live engine importable even where PyInstaller's static
# module analysis cannot resolve the delayed `sentinel.engine` import.
for source in (ROOT / "sentinel").rglob("*.py"):
    relative_parent = source.relative_to(ROOT / "sentinel").parent
    destination = Path("sentinel") / relative_parent
    datas.append((str(source), str(destination)))
binaries = []
hiddenimports = [
    "app.window", "app.theme", "app.widgets", "sentinel.engine", "sentinel.novelty", "src.app_paths", "src.event_store", "src.mobile_controller", "src.platform_inference",
    "src.malware_pipeline", "src.reporting", "src.explainability",
    "sklearn.utils._weight_vector", "sklearn.neighbors._partition_nodes",
    "lightgbm", "xgboost", "shap", "scapy.all", "psutil",
]
hiddenimports.extend(collect_submodules("src.cic_malmem_2022"))
shap_datas, shap_binaries, shap_hiddenimports = collect_all("shap")
datas.extend(shap_datas)
binaries.extend(shap_binaries)
hiddenimports.extend(shap_hiddenimports)
binaries.extend(collect_dynamic_libs("xgboost"))
xgboost_spec = importlib.util.find_spec("xgboost")
if xgboost_spec and xgboost_spec.origin:
    xgboost_version = Path(xgboost_spec.origin).parent / "VERSION"
    if xgboost_version.exists():
        datas.append((str(xgboost_version), "xgboost"))
# PyInstaller's package hooks collect the required native runtime libraries.
# collect_all() is intentionally avoided: it would pull numpy/pandas test suites
# and unrelated Qt WebEngine modules into the shipped application.

a = Analysis(
    [str(ROOT / "scripts" / "sentinel_desktop.py")],
    pathex=[str(ROOT), str(ROOT / "src")], binaries=binaries, datas=datas,
    hiddenimports=hiddenimports, hookspath=[], hooksconfig={},
    runtime_hooks=[str(ROOT / "scripts" / "pyi_rth_local_packages.py")],
    excludes=["streamlit", "fastapi", "uvicorn", "jupyter", "notebook", "ipykernel", "pytest"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, [], exclude_binaries=True, name="Sentinel", debug=False,
    bootloader_ignore_signals=False, strip=False, upx=False, console=False,
    disable_windowed_traceback=False,
    icon=str(ROOT / "assets" / "sentinel.ico"),
    version=str(ROOT / "Sentinel.version"),
)
coll = COLLECT(exe, a.binaries, a.zipfiles, a.datas, strip=False, upx=False, name="Sentinel")
