import argparse
import os
import time
import tracemalloc
from pathlib import Path

import numpy as np
import pandas as pd

import ids_core as core


def main():
    here = Path(__file__).resolve().parent
    p = argparse.ArgumentParser()
    p.add_argument('--csv', default=str(here / 'data' / 'demo_18_02_2015_100k.csv.gz'))
    p.add_argument('--repeat', type=int, default=5)
    a = p.parse_args()
    t0 = time.perf_counter()
    models, meta, _ = core.load_models(here / 'models')
    load_s = time.perf_counter() - t0
    df = core.read_flows(a.csv, usecols=core.needed_columns(models))
    rows = []
    for name, lm in models.items():
        f = here / 'models' / lm.info['file']
        X, _ = core.prepare(df, lm.features, lm.medians)
        times = []
        for _ in range(a.repeat):
            t0 = time.perf_counter()
            lm.model.predict_proba(X)
            times.append(time.perf_counter() - t0)
        tracemalloc.start()
        core.classify(df, lm)
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        rows.append(dict(model=name, file=f.name, file_MB=round(f.stat().st_size / 1e6, 2),
                         features=len(lm.features), flows=len(df),
                         predict_ms=round(1000 * float(np.median(times)), 1),
                         classify_peak_MB=round(peak / 1e6, 1)))
    print(pd.DataFrame(rows).set_index('model').to_string())
    print(f'load_models: {load_s:.2f}s | cpu: {os.cpu_count()}')


if __name__ == '__main__':
    main()
