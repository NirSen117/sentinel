"""Dataset/model monitoring utilities: missingness, schema and PSI drift."""
import numpy as np
import pandas as pd

def data_quality_report(df, expected_columns=None):
    missing_cols=sorted(set(expected_columns or [])-set(df.columns))
    numeric=df.select_dtypes(include="number")
    return {
      "rows":int(len(df)), "columns":int(len(df.columns)),
      "missing_cells":int(df.isna().sum().sum()),
      "missing_rate":float(df.isna().mean().mean()) if df.size else 0.0,
      "duplicate_rows":int(df.duplicated().sum()),
      "infinite_cells":int(np.isinf(numeric.to_numpy()).sum()) if not numeric.empty else 0,
      "missing_required_columns":missing_cols,
      "column_names":[str(c) for c in df.columns]
    }

def population_stability_index(reference, current, bins=10):
    """PSI for one numeric feature using reference quantile bins."""
    a=pd.to_numeric(pd.Series(reference),errors="coerce").replace([np.inf,-np.inf],np.nan).dropna()
    b=pd.to_numeric(pd.Series(current),errors="coerce").replace([np.inf,-np.inf],np.nan).dropna()
    if len(a)<20 or len(b)<20: return {"psi":None,"status":"insufficient_data"}
    edges=np.unique(np.quantile(a,np.linspace(0,1,bins+1)))
    if len(edges)<3: return {"psi":0.0,"status":"constant_reference"}
    edges[0],edges[-1]=-np.inf,np.inf
    ac=np.histogram(a,bins=edges)[0].astype(float); bc=np.histogram(b,bins=edges)[0].astype(float)
    ap=ac/max(ac.sum(),1); bp=bc/max(bc.sum(),1)
    ap=np.clip(ap,1e-6,None); bp=np.clip(bp,1e-6,None)
    psi=float(np.sum((bp-ap)*np.log(bp/ap)))
    return {"psi":psi,"status":"stable" if psi<.1 else ("watch" if psi<.25 else "drift")}
