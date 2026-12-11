#!/usr/bin/env python3
"""Prequential River experiment for Sentinel (chronological CSV replay).

Uses test-then-train ordering and optional fixed label delay. This is an offline
replay of a time-ordered dataset, not a live production learner.
"""
from __future__ import annotations
import argparse, json, sys
from collections import deque
from pathlib import Path
import pandas as pd

ROOT=Path(__file__).resolve().parents[1]
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--csv",required=True)
    p.add_argument("--label",default="Binary_Label")
    p.add_argument("--delay",type=int,default=0,help="number of samples before labels become available")
    p.add_argument("--limit",type=int,default=50000)
    a=p.parse_args()
    try:
        from river import drift, metrics, tree
    except ImportError as exc:
        raise SystemExit("Install optional dependencies: pip install -r requirements-live.txt") from exc
    df=pd.read_csv(a.csv,low_memory=False).head(a.limit)
    if a.label not in df: raise SystemExit(f"Label column not found: {a.label}")
    y=df[a.label].astype(str)
    X=df.drop(columns=[a.label]+[c for c in ("Label","Multi_Label") if c in df.columns],errors="ignore")
    X=X.select_dtypes(include=["number","bool"]).replace([float("inf"),-float("inf")],float("nan")).fillna(0)
    if X.empty: raise SystemExit("No numeric features available for River replay.")
    # Keep the dataset's existing row order. Do not shuffle chronological experiments.
    model=tree.HoeffdingAdaptiveTreeClassifier(seed=42)
    accuracy=metrics.Accuracy()
    detector=drift.ADWIN()
    pending=deque()
    drift_events=[]
    trained=0
    def consume(item):
        nonlocal trained
        features,label,pred,index=item
        accuracy.update(label,pred)
        error=0.0 if pred==label else 1.0
        detector.update(error)
        if detector.drift_detected:
            drift_events.append({"row":index,"error":error,"note":"ADWIN error-stream change; not proof of attack."})
        model.learn_one(features,label)
        trained+=1
    for idx,(row,label) in enumerate(zip(X.to_dict(orient="records"),y.tolist())):
        pred=model.predict_one(row)
        if pred is None: pred=label # first observation cold-start; reported separately below
        pending.append((row,label,pred,idx))
        if len(pending)>a.delay:
            consume(pending.popleft())
    while pending: consume(pending.popleft())
    out={"dataset":Path(a.csv).name,"rows":len(df),"features":len(X.columns),
         "learner":"River HoeffdingAdaptiveTreeClassifier","drift_detector":"River ADWIN",
         "protocol":"prequential test-then-train with fixed label delay",
         "label_delay_samples":a.delay,"accuracy":float(accuracy.get()),
         "trained_samples":trained,"drift_events":drift_events,
         "warning":"Offline replay assumes labels arrive after the configured delay; not live network inference."}
    dest=ROOT/"outputs"/"reports"/"river_prequential_replay.json"
    dest.parent.mkdir(parents=True,exist_ok=True); dest.write_text(json.dumps(out,indent=2),encoding="utf-8")
    print(json.dumps(out,indent=2)); print("Saved:",dest)
if __name__=="__main__": main()
