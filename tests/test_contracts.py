from pathlib import Path
import json
import pandas as pd
from src.platform_inference import nids_features
from src.malware_pipeline import (
    malmem_features,
    malmem_label_mapping,
    list_pretrained_malware_models,
    predict_malware,
)

def test_nids_schema_has_70_unique_features():
    features=nids_features()
    assert len(features)==70
    assert len(set(features))==70

def test_nids_artifacts_exist():
    root=Path(__file__).resolve().parents[1]
    assert (root/"outputs/models/fitted_standard_scaler.joblib").exists()
    assert (root/"outputs/models/LGBMClassifier_binary.joblib").exists()
    assert (root/"outputs/models/LGBMClassifier_multiclass.joblib").exists()

def test_label_mapping_has_benign_and_14_attacks():
    root=Path(__file__).resolve().parents[1]
    mapping=json.loads((root/"outputs/reports/label_mapping.json").read_text())
    assert len(mapping)==15
    assert mapping["0"]=="BENIGN"

def test_malmem_schema_and_artifacts_exist():
    root=Path(__file__).resolve().parents[1]
    features=malmem_features()
    assert len(features)==52
    assert len(set(features))==52
    assert (root/"data/CIC-MalMem-2022/processed/preprocessor.joblib").exists()
    assert set(list_pretrained_malware_models("binary"))=={"LightGBM","RandomForest","LogisticRegression"}
    assert set(list_pretrained_malware_models("multiclass"))=={"LightGBM","RandomForest","LogisticRegression"}
    assert malmem_label_mapping("binary")=={0:"Benign",1:"Malware"}
    assert malmem_label_mapping("multiclass")=={0:"Benign",1:"Ransomware",2:"Spyware",3:"Trojan"}

def test_malmem_pretrained_inference_smoke():
    root=Path(__file__).resolve().parents[1]
    raw_csv=root/"data/CIC-MalMem-2022/raw/Obfuscated-MalMem2022.csv"
    df=pd.read_csv(raw_csv,nrows=10)
    res_bin=predict_malware(df,task="binary",model_name="LightGBM",source="pretrained")
    assert len(res_bin)==10
    assert set(res_bin["prediction_label"]).issubset({"Benign","Malware"})
    res_multi=predict_malware(df,task="multiclass",model_name="RandomForest",source="pretrained")
    assert len(res_multi)==10
    assert set(res_multi["prediction_label"]).issubset({"Benign","Ransomware","Spyware","Trojan"})
