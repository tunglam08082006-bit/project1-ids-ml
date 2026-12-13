import argparse
import json
from pathlib import Path
import pandas as pd

def load_split(root, split="train", task="binary", nrows=None):
    if split not in ("train","validation","test"):
        raise ValueError("split must be train, validation, or test")
    if task not in ("binary","multiclass"):
        raise ValueError("task must be binary or multiclass")
    root=Path(root)
    config=json.loads((root/"analysis/preprocessing.json").read_text(encoding="utf-8"))
    features=config["model_features"]
    target="Label" if task=="binary" else "Attack_code"
    frame=pd.read_csv(root/f"data/{split}.csv.gz",usecols=features+[target],nrows=nrows)
    X=frame[features]; y=frame[target]
    assert set(features).isdisjoint(config["non_features"])
    return X,y

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root",required=True)
    p.add_argument("--split",choices=["train","validation","test"],default="train")
    p.add_argument("--task",choices=["binary","multiclass"],default="binary")
    p.add_argument("--nrows",type=int,default=None)
    a=p.parse_args()
    X,y=load_split(a.root,a.split,a.task,a.nrows)
    print(f"X: {X.shape}; y: {y.shape}; target: {y.name}")
    print(y.value_counts().sort_index().to_string())

