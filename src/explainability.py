"""Model-aware SHAP explanations for Sentinel."""
import numpy as np
import pandas as pd


def summarize_shap_explanation(result: dict, max_features: int = 3) -> str:
    """Turn Sentinel's SHAP result into a cautious, readable explanation."""
    label = str(result.get("predicted_label") or "the selected model output")
    model = str(result.get("model_name") or "the selected model")
    source = str(result.get("source") or "the supplied record")
    rows = int(result.get("explained_rows") or 0)
    local = result.get("local_explanations") or []
    top = local[0].get("top_features", []) if local and isinstance(local[0], dict) else []
    if not top:
        return f"{model} classified {source} as {label}. SHAP returned no local feature contributions for this record."

    lines = [f"{model} classified {source} as {label}. This SHAP explanation uses {rows:,} compatible record(s); the local details below describe the first record."]
    for item in top[:max_features]:
        feature = str(item.get("feature", "unnamed feature"))
        try:
            value = float(item.get("shap_value", 0.0))
        except (TypeError, ValueError):
            continue
        if value > 0:
            direction = "pushed the model output toward the selected class"
        elif value < 0:
            direction = "pushed the model output away from the selected class"
        else:
            direction = "had near-zero contribution to the model output"
        lines.append(f"• {feature}: {direction} (SHAP {value:+.4g}).")
    note = result.get("output_note") or "SHAP describes model output, not cause or intent."
    lines.append(f"These are model feature contributions, not causal evidence or an explanation of live endpoint rules. {note}")
    return "\n".join(lines)

def explain_tree_model(model, X: pd.DataFrame, max_rows: int=100, class_index=None):
    try: import shap
    except ImportError as e: raise RuntimeError("SHAP is not installed. Install requirements-explainability.txt.") from e
    if X.empty: raise ValueError("No rows supplied for explanation.")
    sample=X.iloc[:max_rows].copy(); values=shap.TreeExplainer(model).shap_values(sample); expected=np.asarray(shap.TreeExplainer(model).expected_value)
    if isinstance(values,list):
        idx=0 if class_index is None else int(class_index); idx=max(0,min(idx,len(values)-1)); matrix=np.asarray(values[idx]); base=float(expected.reshape(-1)[idx]) if expected.ndim else float(expected)
    else:
        arr=np.asarray(values)
        if arr.ndim==3:
            idx=0 if class_index is None else int(class_index); idx=max(0,min(idx,arr.shape[2]-1)); matrix=arr[:,:,idx]; base=float(expected.reshape(-1)[idx]) if expected.ndim else float(expected)
        else: idx=class_index; matrix=arr; base=float(expected.reshape(-1)[0])
    if matrix.ndim!=2 or matrix.shape[1]!=sample.shape[1]: raise RuntimeError(f"Unsupported SHAP output shape {matrix.shape}.")
    impacts=pd.DataFrame(matrix,columns=sample.columns,index=sample.index); importance=impacts.abs().mean().sort_values(ascending=False); local=[]
    for ridx,row in impacts.iterrows():
        top=row.reindex(row.abs().sort_values(ascending=False).head(10).index)
        local.append({'row':int(ridx),'base_value':base,'top_features':[{'feature':str(k),'shap_value':float(v),'direction':'increases model output' if v>0 else 'decreases model output'} for k,v in top.items()]})
    return {'feature_importance':[{'feature':str(k),'mean_abs_shap':float(v)} for k,v in importance.items()],'local_explanations':local,'explained_rows':len(sample),'class_index':idx,'output_note':'SHAP explains model output relative to its expected value; it is not causal evidence.'}


def explain_malware_pipeline(pipeline, frame, max_rows=100, class_index=None):
    """Explain the tree estimator after applying the fitted preprocessing pipeline."""
    try:
        import shap
    except ImportError as exc:
        raise RuntimeError("Install requirements-explainability.txt for SHAP.") from exc
    prep=pipeline.named_steps["preprocess"]
    clf=pipeline.named_steps["classifier"]
    transformed=prep.transform(frame.iloc[:max_rows])
    if hasattr(transformed,"toarray"): transformed=transformed.toarray()
    try: names=prep.get_feature_names_out()
    except Exception: names=[f"feature_{i}" for i in range(transformed.shape[1])]
    X=pd.DataFrame(transformed,columns=names)
    result=explain_tree_model(clf,X,max_rows=max_rows,class_index=class_index)
    result["output_note"] += " Features are transformed pipeline features; categorical variables may be one-hot encoded."
    return result


def explain_pretrained_malware(model, preprocessor, X_prepared: pd.DataFrame, max_rows: int = 100, class_index=None):
    """Explain a pre-trained CIC-MalMem-2022 tree model using its fitted preprocessor."""
    if type(model).__name__ == "LogisticRegression":
        raise ValueError("TreeSHAP only supports tree-based models (LightGBM, RandomForest), not LogisticRegression.")
    X_scaled = preprocessor.transform(X_prepared.iloc[:max_rows])
    if hasattr(X_scaled, "toarray"):
        X_scaled = X_scaled.toarray()
    try:
        names = preprocessor.get_feature_names_out()
    except Exception:
        names = list(X_prepared.columns) if X_scaled.shape[1] == X_prepared.shape[1] else [f"feature_{i}" for i in range(X_scaled.shape[1])]
    X_frame = pd.DataFrame(X_scaled, columns=names)
    result = explain_tree_model(model, X_frame, max_rows=max_rows, class_index=class_index)
    result["output_note"] += " Features are StandardScaler-transformed CIC-MalMem-2022 memory features."
    return result
