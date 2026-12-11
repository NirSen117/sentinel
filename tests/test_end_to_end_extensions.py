from pathlib import Path
import pandas as pd
from src.app_paths import get_state_dir, ensure_runtime_dirs
from src.monitoring import data_quality_report, population_stability_index
from src.reporting import write_investigation_report
from src.scanner_agent import detect_csv_detector, scan_inbox_once

def test_quality_report_flags_missing_schema():
    d=pd.DataFrame({"a":[1.0,None,3.0]})
    r=data_quality_report(d,["a","b"])
    assert r["rows"]==3 and r["missing_required_columns"]==["b"]
    assert r["missing_cells"]==1

def test_psi_detects_shift():
    ref=pd.Series(range(1000))
    cur=pd.Series(range(5000,6000))
    r=population_stability_index(ref,cur)
    assert r["psi"] is not None and r["status"]=="drift"

def test_report_writes_html_and_json(tmp_path):
    d=pd.DataFrame({"prediction_label":["BENIGN","ATTACK"],"confidence":[.9,.8]})
    p=write_investigation_report(d,"NIDS",tmp_path/"case.html","flows.csv")
    assert p.exists() and p.with_suffix(".json").exists()

def test_state_dir_and_inbox_scanner(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    assert get_state_dir() == tmp_path.resolve()
    dirs = ensure_runtime_dirs()
    bundle_csv = Path(__file__).resolve().parents[1] / "data/CIC-MalMem-2022/raw/Obfuscated-MalMem2022.csv"
    sample = pd.read_csv(bundle_csv, nrows=5)
    assert detect_csv_detector(sample) == "malware"
    sample_path = dirs["inbox_auto"] / "sample_mem.csv"
    sample.to_csv(sample_path, index=False)
    results = scan_inbox_once()
    assert len(results) == 1
    assert results[0]["module"] == "MALWARE"
    assert results[0]["records"] == 5
    assert not sample_path.exists()
