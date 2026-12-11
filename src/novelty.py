"""Isolation Forest novelty scoring for CICIDS-style tabular flows."""
from __future__ import annotations
import json
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
from sklearn.model_selection import train_test_split

def evaluate_isolation_forest(csv_path,label="Binary_Label",max_rows=100000,random_state=42,output_path=None):
    df=pd.read_csv(csv_path,low_memory=False).head(max_rows)
    if label not in df: raise ValueError(f"Missing label column: {label}")
    y=pd.to_numeric(df[label],errors="coerce").fillna(0).astype(int)
    X=df.drop(columns=[label]+[c for c in ("Label","Multi_Label") if c in df],errors="ignore")
    X=X.select_dtypes(include=["number","bool"]).replace([np.inf,-np.inf],np.nan)
    X=X.fillna(X.median()).fillna(0)
    # Fit only on benign training examples. Test rows are never used for fitting.
    benign_idx=np.flatnonzero(y.to_numpy()==0)
    if len(benign_idx)<50: raise ValueError("At least 50 benign records are required.")
    train_idx,test_idx=train_test_split(benign_idx,test_size=.25,random_state=random_state)
    model=IsolationForest(n_estimators=200,contamination="auto",random_state=random_state,n_jobs=-1)
    model.fit(X.iloc[train_idx])
    train_scores=model.score_samples(X.iloc[train_idx])
    threshold=float(np.quantile(train_scores,.05))
    scores=model.score_samples(X.iloc[test_idx])
    # Evaluate held-out benign plus all attack rows not in benign train.
    eval_idx=np.setdiff1d(np.arange(len(df)),train_idx)
    eval_scores=model.score_samples(X.iloc[eval_idx])
    pred=(eval_scores<threshold).astype(int)
    truth=y.iloc[eval_idx].to_numpy()
    result={"dataset":Path(csv_path).name,"model":"IsolationForest","fit_population":"benign training rows only",
            "train_benign_rows":int(len(train_idx)),"evaluation_rows":int(len(eval_idx)),
            "threshold":threshold,"classification_report":classification_report(truth,pred,output_dict=True,zero_division=0),
            "confusion_matrix":confusion_matrix(truth,pred).tolist(),
            "note":"Anomaly score is not an attack verdict. Evaluation uses dataset labels and does not establish zero-day detection."}
    if len(np.unique(truth))==2:
        result["roc_auc_anomaly_score"]=float(roc_auc_score(truth,-eval_scores))
    if output_path is None:
        from src.app_paths import get_state_dir
        out=get_state_dir()/"outputs"/"reports"/"isolation_forest_novelty.json"
    else:
        out=Path(output_path)
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,indent=2),encoding="utf-8")
    return result
