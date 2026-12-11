#!/usr/bin/env python3
import argparse,json
from src.novelty import evaluate_isolation_forest
p=argparse.ArgumentParser()
p.add_argument("--csv",required=True)
p.add_argument("--label",default="Binary_Label")
p.add_argument("--max-rows",type=int,default=100000)
a=p.parse_args()
print(json.dumps(evaluate_isolation_forest(a.csv,a.label,a.max_rows),indent=2))
