from __future__ import annotations
import argparse, gc, hashlib, json, os, platform, time
from pathlib import Path
import numpy as np
import pandas as pd

IPS = ["IPV4_SRC_ADDR", "IPV4_DST_ADDR"]
TARGETS = ["Label", "Attack"]
TIMESTAMPS = ["FLOW_START_MILLISECONDS", "FLOW_END_MILLISECONDS"]
EXCLUDED = IPS + ["DNS_QUERY_ID"] + TIMESTAMPS
EXPECTED_CLASSES = ["Benign", "Analysis", "Backdoor", "DoS", "Exploits", "Fuzzers", "Generic", "Reconnaissance", "Shellcode", "Worms"]
SEED = 202416541

def log(msg): print(time.strftime("%H:%M:%S"), msg, flush=True)
def dump(obj, path):
    Path(path).write_text(json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False, default=lambda x: x.item() if isinstance(x,np.generic) else str(x)), encoding="utf-8")
def sha256(path):
    h=hashlib.sha256()
    with open(path,"rb") as f:
        for b in iter(lambda:f.read(8*1024*1024), b""): h.update(b)
    return h.hexdigest()
def counts(df):
    s=df["Attack"].value_counts().reindex(EXPECTED_CLASSES,fill_value=0)
    return pd.DataFrame({"Attack":s.index,"count":s.values,"percent":s.values/len(df)*100})
def compact(df):
    for c in df.select_dtypes("integer"):
        df[c]=pd.to_numeric(df[c],downcast="unsigned" if df[c].min()>=0 else "integer")
    return df
def audit(args):
    out=Path(args.output)
    for d in ("data","analysis","code","work"): (out/d).mkdir(parents=True,exist_ok=True)
    log("Hashing original files")
    manifest={"input":str(Path(args.input).resolve()),"input_bytes":Path(args.input).stat().st_size,"input_sha256":sha256(args.input),
              "dictionary":str(Path(args.dictionary).resolve()),"dictionary_sha256":sha256(args.dictionary),
              "seed":SEED,"python":platform.python_version(),"pandas":pd.__version__,"numpy":np.__version__,
              "created_utc":pd.Timestamp.now(tz="UTC").isoformat()}
    log("Reading complete CSV")
    df=pd.read_csv(args.input,dtype={**{c:"category" for c in IPS},"Attack":"category"},low_memory=False)
    n=len(df); features=[c for c in df if c not in TARGETS]; numeric=[c for c in features if c not in IPS]
    dictionary=pd.read_csv(args.dictionary)
    manifest["dictionary_whitespace_trimmed"] = int(dictionary.Feature.ne(dictionary.Feature.str.strip()).sum())
    dictionary["Feature"] = dictionary.Feature.str.strip()
    manifest["dataset"] = "NF-UNSW-NB15-v3"
    manifest["feature_count"] = len(features)
    assert len(features)==53 and len(df.columns)==55
    assert set(features)==set(dictionary.Feature), "Feature dictionary/header mismatch"
    assert not dictionary.Feature.duplicated().any()
    assert set(df.Attack.dropna().astype(str))<=set(EXPECTED_CLASSES)
    manifest.update(raw_rows=n,columns=list(df.columns),feature_columns=features,numeric_columns=numeric)
    issues={}
    for c in numeric+["Label"]:
        old=df[c]; converted=pd.to_numeric(old,errors="coerce")
        issues[c]={"missing":int(old.isna().sum()),"non_numeric":int((old.notna() & converted.isna()).sum()),
                   "infinite":int(np.isinf(converted.to_numpy(dtype=float)).sum()),"negative":int((converted<0).sum())}
        df[c]=converted
    counts(df).to_csv(out/"analysis/class_counts_raw.csv",index=False)
    invalid = df[TARGETS].isna().any(axis=1) | ~df.Label.isin([0,1])
    invalid |= (df.Label.eq(0) != df.Attack.eq("Benign"))
    for c in IPS:
        valid_ips={}
        import ipaddress
        for ip in df[c].cat.categories:
            try: valid_ips[ip]=isinstance(ipaddress.ip_address(ip),ipaddress.IPv4Address)
            except ValueError: valid_ips[ip]=False
        invalid |= ~df[c].map(valid_ips).fillna(False).astype(bool)
    domain_bad=pd.Series(False,index=df.index)
    for c in ["L4_SRC_PORT","L4_DST_PORT"]:
        domain_bad |= df[c].notna() & ((df[c]<0)|(df[c]>65535)|(df[c]%1!=0))
    domain_bad |= df.PROTOCOL.notna() & ((df.PROTOCOL<0)|(df.PROTOCOL>255)|(df.PROTOCOL%1!=0))
    invalid |= domain_bad
    manifest["quarantined_rows"]=int(invalid.sum())
    if invalid.any():
        q=df.loc[invalid].copy(); q.insert(0,"source_row_id",q.index.to_numpy()+1)
        q.to_csv(out/"data/quarantine.csv.gz",index=False,compression={"method":"gzip","compresslevel":3,"mtime":0})
    df=df.loc[~invalid].copy()
    df.index.name="source_index"
    compact(df)
    log(f"Loaded {n:,} rows; memory {df.memory_usage(deep=True).sum()/2**20:.1f} MiB")
    pd.DataFrame(issues).T.rename_axis("feature").to_csv(out/"analysis/quality_numeric.csv")
    log("Auditing exact duplicate records")
    dup=df.duplicated(keep="first")
    manifest["exact_duplicate_rows_removed"]=int(dup.sum())
    if dup.any():
        pd.DataFrame({"source_row_id":df.index[dup].to_numpy()+1}).to_csv(out/"data/removed_duplicate_rows.csv.gz",index=False,compression={"method":"gzip","compresslevel":3,"mtime":0})
    counts(df.loc[dup]).to_csv(out/"analysis/class_counts_removed_duplicates.csv",index=False) if dup.any() else None
    clean=df.loc[~dup].copy(); del df; gc.collect()
    manifest["clean_rows"]=len(clean)
    counts(clean).to_csv(out/"analysis/class_counts_clean.csv",index=False)
    clean[numeric]=clean[numeric].replace([np.inf,-np.inf],np.nan)
    baseline=[c for c in numeric if c not in EXCLUDED]
    manifest["baseline_candidates"]=baseline
    log("Computing feature statistics")
    stats=[]
    for c in numeric:
        s=clean[c]; q=s.quantile([.01,.25,.5,.75,.99])
        stats.append({"feature":c,"dtype":str(s.dtype),"missing":int(s.isna().sum()),"unique":int(s.nunique()),
                      "zeros":int(s.eq(0).sum()),"zero_pct":float(s.eq(0).mean()*100),
                      "min":float(s.min()),"p01":float(q.loc[.01]),"p25":float(q.loc[.25]),"median":float(q.loc[.5]),
                      "p75":float(q.loc[.75]),"p99":float(q.loc[.99]),"max":float(s.max()),"mean":float(s.mean())})
    pd.DataFrame(stats).to_csv(out/"analysis/feature_statistics_clean.csv",index=False)
    manifest["unique_ips"]={c:int(clean[c].nunique()) for c in IPS}
    manifest["diagnostics"]={
        "zero_flow_duration":int(clean.FLOW_DURATION_MILLISECONDS.eq(0).sum()),
        "zero_input_packets":int(clean.IN_PKTS.eq(0).sum()),
        "ttl_min_gt_max":int((clean.MIN_TTL>clean.MAX_TTL).sum()),
        "min_ip_packet_gt_max":int((clean.MIN_IP_PKT_LEN>clean.MAX_IP_PKT_LEN).sum()),
        "shortest_packet_gt_longest":int((clean.SHORTEST_FLOW_PKT>clean.LONGEST_FLOW_PKT).sum()),
        "packet_bin_sum_gt_in_out":int((clean[[c for c in numeric if c.startswith("NUM_PKTS_")]].sum(axis=1)>clean.IN_PKTS.astype("int64")+clean.OUT_PKTS.astype("int64")).sum())}
    duration_from_timestamps=clean[TIMESTAMPS[1]].astype("int64")-clean[TIMESTAMPS[0]].astype("int64")
    duration_gap=duration_from_timestamps-clean.FLOW_DURATION_MILLISECONDS.astype("float64")
    manifest["diagnostics"].update(
        end_before_start=int((duration_from_timestamps<0).sum()),
        timestamp_duration_disagreement=int(duration_gap.ne(0).sum()),
        timestamp_duration_gap_gt_1ms=int(duration_gap.abs().gt(1).sum()),
        timestamp_duration_max_abs_gap_ms=float(duration_gap.abs().max()),
        iat_src_min_gt_max=int((clean.SRC_TO_DST_IAT_MIN>clean.SRC_TO_DST_IAT_MAX).sum()),
        iat_dst_min_gt_max=int((clean.DST_TO_SRC_IAT_MIN>clean.DST_TO_SRC_IAT_MAX).sum()),
        iat_src_avg_outside_minmax=int(((clean.SRC_TO_DST_IAT_AVG<clean.SRC_TO_DST_IAT_MIN)|(clean.SRC_TO_DST_IAT_AVG>clean.SRC_TO_DST_IAT_MAX)).sum()),
        iat_dst_avg_outside_minmax=int(((clean.DST_TO_SRC_IAT_AVG<clean.DST_TO_SRC_IAT_MIN)|(clean.DST_TO_SRC_IAT_AVG>clean.DST_TO_SRC_IAT_MAX)).sum()))
    manifest["timestamp_range_utc"]={c:{"min":pd.to_datetime(clean[c].min(),unit="ms",utc=True).isoformat(),
                                                "max":pd.to_datetime(clean[c].max(),unit="ms",utc=True).isoformat()} for c in TIMESTAMPS}
    log("Building exact bidirectional 5-tuple groups")
    src=clean.IPV4_SRC_ADDR.astype(str)
    dst=clean.IPV4_DST_ADDR.astype(str)
    forward=(src<dst)|((src==dst)&(clean.L4_SRC_PORT<=clean.L4_DST_PORT))
    tuples=pd.DataFrame({"ip_a":src.where(forward,dst).astype("category"),
                         "port_a":clean.L4_SRC_PORT.where(forward,clean.L4_DST_PORT),
                         "ip_b":dst.where(forward,src).astype("category"),
                         "port_b":clean.L4_DST_PORT.where(forward,clean.L4_SRC_PORT),
                         "protocol":clean.PROTOCOL})
    tuple_id, unique_tuple=pd.factorize(pd.MultiIndex.from_frame(tuples),sort=False)
    tuple_sizes=np.bincount(tuple_id)
    manifest["bidirectional_tuple_groups"]=len(tuple_sizes)
    manifest["largest_tuple_rows"]=int(tuple_sizes.max())
    del tuples,unique_tuple,src,dst,forward; gc.collect()
    log("Auditing identical predictor vectors and label conflicts")
    pred_hash=pd.util.hash_pandas_object(clean[baseline],index=False).to_numpy()
    hash_dups=pd.Series(pred_hash).duplicated().sum()
    exact_pred_dups=clean.duplicated(subset=baseline).sum()
    assert hash_dups==exact_pred_dups,"Hash collision: cannot safely group predictors"
    ph=pd.DataFrame({"hash":pred_hash,"Attack":clean.Attack.astype(str).to_numpy(),"Label":clean.Label.to_numpy()})
    ambiguity=ph.groupby("hash",sort=False).agg(rows=("hash","size"),classes=("Attack","nunique"),binary_classes=("Label","nunique"))
    manifest["identical_predictor_extra_rows"]=int(exact_pred_dups)
    manifest["predictor_conflict_groups"]=int(ambiguity.classes.gt(1).sum())
    manifest["predictor_conflict_rows"]=int(ambiguity.loc[ambiguity.classes.gt(1),"rows"].sum())
    manifest["predictor_binary_conflict_groups"]=int(ambiguity.binary_classes.gt(1).sum())
    manifest["predictor_binary_conflict_rows"]=int(ambiguity.loc[ambiguity.binary_classes.gt(1),"rows"].sum())
    ambiguity.loc[ambiguity.classes.gt(1)].to_csv(out/"analysis/conflicting_predictor_groups.csv")
    del ph,ambiguity; gc.collect()
    log("Joining related groups (5-tuple OR identical predictors)")
    parent=np.arange(len(tuple_sizes),dtype=np.int32); size=np.ones(len(parent),dtype=np.int32)
    def find(x):
        while parent[x]!=x:
            parent[x]=parent[parent[x]]; x=parent[x]
        return x
    order=np.argsort(pred_hash,kind="stable")
    adjacent=np.flatnonzero(pred_hash[order][1:]==pred_hash[order][:-1])
    for j in adjacent:
        a=find(tuple_id[order[j]]); b=find(tuple_id[order[j+1]])
        if a!=b:
            if size[a]<size[b]: a,b=b,a
            parent[b]=a; size[a]+=size[b]
    roots=np.array([find(i) for i in range(len(parent))],dtype=np.int32)
    group_id,_=pd.factorize(roots[tuple_id],sort=False)
    group_sizes=np.bincount(group_id)
    manifest["final_groups"]=len(group_sizes)
    manifest["largest_group_rows"]=int(group_sizes.max())
    manifest["group_size_quantiles"]={str(p):float(np.quantile(group_sizes,p)) for p in [.5,.9,.99,1]}
    clean.to_pickle(out/"work/clean.pkl")
    np.savez_compressed(out/"work/group_keys.npz",group_id=group_id,tuple_id=tuple_id,predictor_hash=pred_hash)
    pd.DataFrame({"group_id":group_id,"Attack":clean.Attack.astype(str).to_numpy()}).groupby(["group_id","Attack"]).size().unstack(fill_value=0).reindex(columns=EXPECTED_CLASSES,fill_value=0).to_csv(out/"work/group_class_counts.csv")
    dictionary.to_csv(out/"analysis/original_feature_dictionary.csv",index=False)
    dump(manifest,out/"analysis/manifest.json")
    log("Audit completed")
    print(json.dumps({k:v for k,v in manifest.items() if k not in ["columns","feature_columns","numeric_columns","baseline_candidates"]},ensure_ascii=False,indent=2),flush=True)

def split(args):
    out=Path(args.output); manifest=json.loads((out/"analysis/manifest.json").read_text(encoding="utf-8"))
    assert sha256(args.input)==manifest["input_sha256"],"Input changed since audit"
    log("Reading audited data and group counts")
    df=pd.read_pickle(out/"work/clean.pkl")
    keys=np.load(out/"work/group_keys.npz")
    gid=keys["group_id"]
    gcnt=pd.read_csv(out/"work/group_class_counts.csv",index_col=0).reindex(columns=EXPECTED_CLASSES,fill_value=0)
    assert np.array_equal(gcnt.index.to_numpy(),np.arange(len(gcnt)))
    g=gcnt.to_numpy(dtype=np.int64); totals=g.sum(axis=0)
    assert np.all(totals>0)
    per_class_groups=(g>0).sum(axis=0)
    assert np.all(per_class_groups>=3),"A class has fewer than 3 independent groups"
    log(f"Assigning {len(g):,} groups using deterministic stratified greedy allocation")
    g_aug=np.column_stack((g,g.sum(axis=1)))
    total_aug=g_aug.sum(axis=0)
    normalized=g_aug/total_aug
    fractions=np.array([.6,.2,.2])
    current=np.zeros((3,g_aug.shape[1]),dtype=float)
    rng=np.random.default_rng(SEED)
    order=np.lexsort((rng.random(len(g)), -normalized.max(axis=1)))
    assignment=np.empty(len(g),dtype=np.uint8)
    for k in order:
        v=normalized[k]
        s=int(np.argmax((fractions[:,None]-current) @ v))
        assignment[k]=s; current[s]+=v
    row_split=assignment[gid]
    split_names=["train","validation","test"]
    tab=pd.DataFrame({name:np.bincount(pd.Categorical(df.Attack,categories=EXPECTED_CLASSES).codes[row_split==i],minlength=len(EXPECTED_CLASSES))
                      for i,name in enumerate(split_names)},index=EXPECTED_CLASSES)
    tab.index.name="Attack"; tab["total"]=tab.sum(axis=1)
    assert (tab[split_names]>0).all().all()
    tab.to_csv(out/"analysis/class_counts_by_split.csv")
    numeric=manifest["baseline_candidates"]
    training=df.loc[row_split==0,numeric]
    medians=training.median()
    all_missing=training.columns[training.notna().sum()==0].tolist()
    constant=training.columns[training.nunique(dropna=True)<=1].tolist()
    features=[c for c in numeric if c not in constant]
    assert len(features)>0
    preproc={"candidate_features":numeric,"model_features":features,"excluded_from_candidates":EXCLUDED,
             "train_constant_or_all_missing":constant,"train_all_missing":all_missing,
             "train_medians":{c:float(medians[c]) for c in features},"scaling":"none (tree models planned)",
             "missing_policy":"replace +/-inf with NaN, then fill using saved TRAIN median",
             "encoding":"retain provided numeric codes; do not imply ordinal semantics",
             "label_binary":{"Benign":0,"Attack":1},"attack_codes":{c:i for i,c in enumerate(EXPECTED_CLASSES)},
             "non_features":["source_row_id","group_id","Label","Attack","Attack_code","split"]}
    dump(preproc,out/"analysis/preprocessing.json")
    train_summary=training[features].describe(percentiles=[.01,.25,.5,.75,.99]).T
    train_summary.to_csv(out/"analysis/train_feature_statistics.csv")
    sample=training[features].sample(n=min(100000,len(training)),random_state=SEED).fillna(medians[features])
    corr=sample.rank(method="average").corr(method="pearson")
    corr.to_csv(out/"analysis/train_spearman_correlations.csv")
    pairs=[]
    for i,a in enumerate(features):
        for b in features[i+1:]:
            if np.isfinite(corr.loc[a,b]) and abs(corr.loc[a,b])>=.90:
                pairs.append({"feature_a":a,"feature_b":b,"spearman":float(corr.loc[a,b])})
    pd.DataFrame(pairs,columns=["feature_a","feature_b","spearman"]).sort_values("spearman",key=lambda s:s.abs(),ascending=False).to_csv(out/"analysis/train_high_correlations.csv",index=False)
    hist=[]
    hist_features=["IN_BYTES","OUT_BYTES","IN_PKTS","FLOW_DURATION_MILLISECONDS","SRC_TO_DST_IAT_AVG","DST_TO_SRC_IAT_AVG"]
    for feature in hist_features:
        train_values=df.loc[row_split==0,feature].to_numpy(dtype=float)
        finite_train=train_values[np.isfinite(train_values)&(train_values>=0)]
        upper=max(1.0, float(np.ceil(np.log10(1+finite_train.max()))))
        edges=np.arange(0,upper+.25001,.25)
        for label in [0,1]:
            values=df.loc[(row_split==0)&df.Label.eq(label),feature].to_numpy(dtype=float)
            values=values[np.isfinite(values)&(values>=0)]
            freq,_=np.histogram(np.log10(1+values),bins=edges)
            assert int(freq.sum())==len(values), "Histogram omitted finite nonnegative values"
            for lo,hi,count in zip(edges[:-1],edges[1:],freq):
                hist.append({"feature":feature,"Label":label,"log10_lower":lo,"log10_upper":hi,"count":int(count),"class_n":len(values)})
    pd.DataFrame(hist).to_csv(out/"analysis/train_log_histograms.csv",index=False)
    train_zero=pd.DataFrame({"feature":features,"zero_pct":[float(training[c].eq(0).mean()*100) for c in features]})
    train_zero.to_csv(out/"analysis/train_zero_values.csv",index=False)
    del training,sample,corr,normalized,g_aug; gc.collect()
    split_summary=[]
    manifest["groups_per_class_total"]={c:int(per_class_groups[i]) for i,c in enumerate(EXPECTED_CLASSES)}
    manifest["groups_per_class_by_split"]={name:{c:int(((g[:,j]>0)&(assignment==i)).sum()) for j,c in enumerate(EXPECTED_CLASSES)} for i,name in enumerate(split_names)}
    manifest["split_method"]="Connected components: canonical bidirectional 5-tuple OR identical 48-candidate numeric predictors (excluding absolute timestamps); largest-relative-group-first stratified greedy allocation; seed breaks ties"
    manifest["requested_split_ratios"]={n:float(f) for n,f in zip(split_names,fractions)}
    manifest["model_feature_count"]=len(features)
    for i,name in enumerate(split_names):
        mask=row_split==i; part=df.loc[mask,features+TARGETS].copy()
        missing_before=int(part[features].isna().sum().sum())
        part[features]=part[features].fillna(medians[features])
        part.insert(0,"group_id",gid[mask])
        part.insert(0,"source_row_id",df.index[mask].to_numpy()+1)
        part["Attack_code"]=part.Attack.astype(str).map(preproc["attack_codes"]).astype("uint8")
        path=out/f"data/{name}.csv.gz"
        log(f"Writing {name}: {len(part):,} rows")
        part.to_csv(path,index=False,compression={"method":"gzip","compresslevel":3,"mtime":0},chunksize=100000)
        split_summary.append({"split":name,"rows":len(part),"percent":len(part)/len(df)*100,"groups":int((assignment==i).sum()),
                              "benign":int(part.Label.eq(0).sum()),"attack":int(part.Label.eq(1).sum()),
                              "imputed_cells":missing_before,"bytes":path.stat().st_size,"sha256":sha256(path)})
        del part; gc.collect()
    metadata=df[EXCLUDED].copy()
    metadata.insert(0,"source_row_id",df.index.to_numpy()+1)
    metadata.insert(1,"group_id",gid)
    metadata.insert(2,"split",np.array(split_names)[row_split])
    metadata.to_csv(out/"data/row_metadata.csv.gz",index=False,compression={"method":"gzip","compresslevel":3,"mtime":0},chunksize=100000)
    del metadata; gc.collect()
    manifest["split_summary"]=split_summary
    pd.DataFrame(split_summary).to_csv(out/"analysis/split_summary.csv",index=False)
    pd.DataFrame({"group_id":np.arange(len(assignment)),"split":np.array(split_names)[assignment]}).to_csv(out/"data/group_assignments.csv.gz",index=False,compression={"method":"gzip","compresslevel":3,"mtime":0})
    full_hash=pd.util.hash_pandas_object(df[manifest["feature_columns"]],index=False).to_numpy()
    fh=pd.DataFrame({"hash":full_hash,"Attack":df.Attack.astype(str).to_numpy()})
    assert pd.Series(full_hash).duplicated().sum()==df.duplicated(subset=manifest["feature_columns"]).sum()
    full_amb=fh.groupby("hash").agg(rows=("hash","size"),classes=("Attack","nunique"))
    manifest["all_feature_conflict_groups"]=int(full_amb.classes.gt(1).sum())
    manifest["all_feature_conflict_rows"]=int(full_amb.loc[full_amb.classes.gt(1),"rows"].sum())
    del full_hash,fh,full_amb;gc.collect()
    ip_sets=[]
    for i in range(3):
        ip_sets.append(set(df.loc[row_split==i,IPS[0]].astype(str)) | set(df.loc[row_split==i,IPS[1]].astype(str)))
    manifest["timestamp_ranges_by_split"]={name:{c:{"min":pd.to_datetime(df.loc[row_split==i,c].min(),unit="ms",utc=True).isoformat(),
                                                          "max":pd.to_datetime(df.loc[row_split==i,c].max(),unit="ms",utc=True).isoformat()} for c in TIMESTAMPS}
                                           for i,name in enumerate(split_names)}
    manifest["shared_ips"]={f"{split_names[i]}__{split_names[j]}":len(ip_sets[i]&ip_sets[j]) for i in range(3) for j in range(i+1,3)}
    dump(manifest,out/"analysis/manifest.json")
    log("Verifying exported datasets by reading every output row")
    validation={"status":"running","checks":{}}
    seen_rows=np.zeros(manifest["raw_rows"]+1,dtype=np.uint8)
    observed_groups=np.full(len(assignment),255,dtype=np.uint8)
    seen_hash=[];seen_split=[]
    total_read=0
    for i,name in enumerate(split_names):
        observed_counts={c:0 for c in EXPECTED_CLASSES}; rows=0;gn=set()
        for chunk in pd.read_csv(out/f"data/{name}.csv.gz",chunksize=100000):
            assert chunk.columns.tolist()==["source_row_id","group_id"]+features+TARGETS+["Attack_code"]
            ids=chunk.source_row_id.to_numpy(dtype=np.int64); gids=chunk.group_id.to_numpy(dtype=np.int64)
            assert len(np.unique(ids))==len(ids) and np.all(seen_rows[ids]==0)
            seen_rows[ids]=1
            assert np.all((observed_groups[gids]==255)|(observed_groups[gids]==i))
            observed_groups[gids]=i
            assert np.all(assignment[gids]==i)
            assert np.isfinite(chunk[features].to_numpy(dtype=float)).all()
            assert ((chunk.Label==0)==chunk.Attack.eq("Benign")).all()
            assert (chunk.Attack.map(preproc["attack_codes"])==chunk.Attack_code).all()
            for c,v in chunk.Attack.value_counts().items(): observed_counts[c]+=int(v)
            rows+=len(chunk);gn.update(gids.tolist())
            seen_hash.append(pd.util.hash_pandas_object(chunk[features].astype("float64"),index=False).to_numpy())
            seen_split.append(np.full(len(chunk),i,dtype=np.uint8))
        assert rows==split_summary[i]["rows"]
        assert all(observed_counts[c]==int(tab.loc[c,name]) for c in EXPECTED_CLASSES)
        assert len(gn)==split_summary[i]["groups"]
        total_read+=rows
        log(f"Verified {name}: {rows:,} rows")
    assert total_read==manifest["clean_rows"]
    h=np.concatenate(seen_hash); s=np.concatenate(seen_split)
    order=np.argsort(h,kind="stable"); hs=h[order];ss=s[order]
    assert not np.any((hs[1:]==hs[:-1])&(ss[1:]!=ss[:-1])),"Identical final model inputs cross splits"
    t=keys["tuple_id"];order=np.argsort(t,kind="stable")
    assert not np.any((t[order][1:]==t[order][:-1])&(row_split[order][1:]!=row_split[order][:-1]))
    assert sha256(args.input)==manifest["input_sha256"],"Raw CSV was modified"
    assert sha256(args.dictionary)==manifest["dictionary_sha256"],"Raw dictionary was modified"
    validation={"status":"passed","rows_read":total_read,"checks":{
        "all_output_rows_reloaded":True,"source_row_ids_disjoint":True,"group_ids_disjoint":True,
        "bidirectional_5tuple_disjoint":True,"identical_final_predictors_disjoint":True,
        "finite_numeric_model_inputs":True,"label_consistency":True,"all_classes_in_all_splits":True,
        "per_class_counts_match":True,"preprocessing_fit_on_train_only":True,
        "raw_csv_sha256_unchanged":True,"dictionary_sha256_unchanged":True},
        "note":"No predictive performance, false-positive reduction, temporal or host-disjoint generalization has been evaluated."}
    dump(validation,out/"analysis/validation_checks.json")
    log("ALL DATA VALIDATION CHECKS PASSED")
    print(tab.to_string(),flush=True)
    print(json.dumps(split_summary,indent=2),flush=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input",required=True)
    p.add_argument("--dictionary",required=True)
    p.add_argument("--output",required=True)
    p.add_argument("--stage",choices=["audit","split","all"],default="all")
    args=p.parse_args()
    if args.stage in ["audit","all"]: audit(args)
    if args.stage in ["split","all"]: split(args)

if __name__=="__main__": main()

