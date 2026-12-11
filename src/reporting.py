"""Exportable analyst report generation."""
from datetime import datetime, timezone
from pathlib import Path
import json, html
import pandas as pd

def write_investigation_report(results, module, output_path, source_name=None, explanation=None, evaluation=None):
    out=Path(output_path); out.parent.mkdir(parents=True,exist_ok=True)
    df=results.copy()
    summary={"module":module,"created_utc":datetime.now(timezone.utc).isoformat(),
      "source":source_name,"records":int(len(df)),
      "predictions":df.get("prediction_label",df.get("prediction",pd.Series(dtype=str))).astype(str).value_counts().to_dict(),
      "mean_confidence":float(df["confidence"].mean()) if "confidence" in df else None}
    payload={"summary":summary,"explanation":explanation,"evaluation":evaluation}
    table=df.head(200).to_html(index=False,escape=True)
    exp_html="<pre>"+html.escape(json.dumps(explanation,indent=2))+"</pre>" if explanation else "<p>No SHAP explanation attached.</p>"
    evaluation_html=("<h2>Reference-label evaluation</h2><pre>"+html.escape(json.dumps(evaluation,indent=2,default=str))+"</pre>") if evaluation else "<p>No reference-label metrics were available for this prediction batch.</p>"
    doc=f"""<!doctype html><html><head><meta charset='utf-8'><title>Sentinel Investigation Report</title>
<style>body{{font:14px Arial;margin:32px;color:#172033}}h1{{color:#142b45}}table{{border-collapse:collapse;width:100%;font-size:12px}}td,th{{border:1px solid #ccd3dd;padding:6px}}th{{background:#edf2f7}}pre{{white-space:pre-wrap;background:#f4f6f8;padding:12px}}</style></head>
<body><h1>Sentinel Investigation Report</h1><pre>{html.escape(json.dumps(summary,indent=2))}</pre>{evaluation_html}<h2>Prediction sample (up to 200 rows)</h2>{table}<h2>Explainability</h2>{exp_html}</body></html>"""
    out.write_text(doc,encoding="utf-8")
    out.with_suffix(".json").write_text(json.dumps(payload,indent=2,default=str),encoding="utf-8")
    return out
