import argparse, json
from pathlib import Path
import numpy as np
import pandas as pd
from prepare_data import dump, log

def main():
    p=argparse.ArgumentParser();p.add_argument("--output",required=True);a=p.parse_args();o=Path(a.output)
    m=json.loads((o/"analysis/manifest.json").read_text(encoding="utf-8"))
    df=pd.read_pickle(o/"work/clean.pkl")
    keys=np.load(o/"work/group_keys.npz");gid=keys["group_id"]
    assignments=pd.read_csv(o/"data/group_assignments.csv.gz")
    split=assignments.split.to_numpy()[gid]
    rows=[]
    for title,columns in [("all_53_features",m["feature_columns"]),("model_48_features",m["baseline_candidates"])]:
        h=pd.util.hash_pandas_object(df[columns],index=False).to_numpy()
        assert pd.Series(h).duplicated().sum()==df.duplicated(subset=columns).sum()
        tmp=pd.DataFrame({"hash":h,"Attack":df.Attack.astype(str).to_numpy(),"Label":df.Label.to_numpy()})
        nc=tmp.groupby("hash").Attack.nunique()
        ambiguous=np.isin(h,nc.index[nc>1].to_numpy())
        for c in m["groups_per_class_total"]:
            mask=df.Attack.eq(c).to_numpy()
            rows.append({"scope":title,"Attack":c,"total_rows":int(mask.sum()),"ambiguous_rows":int((ambiguous&mask).sum())})
    pd.DataFrame(rows).to_csv(o/"analysis/ambiguity_by_class.csv",index=False)
    groups=pd.read_csv(o/"work/group_class_counts.csv",index_col=0)
    groups["total_rows"]=groups.sum(axis=1)
    groups["split"]=assignments.split.to_numpy()
    groups.nlargest(20,"total_rows").to_csv(o/"analysis/largest_groups.csv")
    dict_df=pd.read_csv(o/"analysis/original_feature_dictionary.csv")
    feature_rows=[]
    for _,r in dict_df.iterrows():
        c=r.Feature
        if c in ["IPV4_SRC_ADDR","IPV4_DST_ADDR"]: group="Địa chỉ mạng"; role="Chỉ metadata chia nhóm";semantic="Định danh; không dùng học"
        elif c in ["FLOW_START_MILLISECONDS","FLOW_END_MILLISECONDS"]: group="Thời điểm tuyệt đối";role="Chỉ metadata";semantic="Unix epoch mili giây; loại khỏi baseline để hạn chế học lịch thu thập"
        elif "_IAT_" in c: group="Khoảng cách giữa gói tin";role="Đầu vào";semantic="MIN/MAX/AVG/STDDEV theo tên cột; đơn vị không nêu trong từ điển; không tự quy đổi"
        elif c=="DNS_QUERY_ID": group="DNS";role="Chỉ metadata";semantic="Mã giao dịch; loại khỏi baseline"
        elif c.startswith("L4_"):group="Cổng dịch vụ";role="Đầu vào";semantic="Mã cổng; khảo sát loại/giữ ở tuần 8-9"
        elif c in ["PROTOCOL","L7_PROTO"]:group="Giao thức";role="Đầu vào";semantic="Mã danh mục; giữ mã số gốc, không diễn giải thứ tự"
        elif c.endswith("TCP_FLAGS"):group="Cờ TCP";role="Đầu vào";semantic="Bit mask; có thể tách bit trong thực nghiệm sau"
        elif "DURATION" in c:group="Thời lượng";role="Đầu vào";semantic="Mili giây; giữ số 0; DURATION_OUT mô tả nguồn chưa rõ"
        elif c in ["MIN_TTL","MAX_TTL"]:group="TTL";role="Đầu vào";semantic="TTL theo mô tả nguồn; đặc trưng môi trường cần ablation sau"
        elif c in ["LONGEST_FLOW_PKT","SHORTEST_FLOW_PKT","MIN_IP_PKT_LEN","MAX_IP_PKT_LEN"]:group="Kích thước gói";role="Đầu vào";semantic="Byte"
        elif c.startswith("NUM_PKTS_"):group="Phân bố kích thước gói";role="Đầu vào";semantic="Số gói trong khoảng kích thước"
        elif c.startswith("RETRANSMITTED"):group="Truyền lại";role="Đầu vào";semantic="Byte hoặc số gói theo hậu tố"
        elif c.startswith("TCP_WIN"):group="Cửa sổ TCP";role="Đầu vào";semantic="Giá trị cửa sổ TCP theo nguồn"
        elif c.startswith("ICMP"):group="ICMP";role="Đầu vào";semantic="Mã loại/code; không coi là đại lượng liên tục"
        elif c.startswith("DNS"):group="DNS";role="Đầu vào";semantic="DNS_QUERY_TYPE là mã; DNS_TTL_ANSWER là TTL theo nguồn"
        elif c.startswith("FTP"):group="FTP";role="Đầu vào";semantic="Mã trả lời, giữ mã gốc"
        elif "THROUGHPUT" in c:group="Tốc độ";role="Đầu vào";semantic="bit/giây theo từ điển"
        elif "SECOND_BYTES" in c:group="Tốc độ";role="Đầu vào";semantic="byte/giây theo từ điển"
        else:group="Lưu lượng";role="Đầu vào";semantic="Byte hoặc số gói theo hậu tố"
        feature_rows.append({"feature":c,"description_original":r.Description,"group_vi":group,"role_vi":role,"handling_vi":semantic})
    pd.DataFrame(feature_rows).to_csv(o/"analysis/feature_catalog.csv",index=False,encoding="utf-8-sig")
    stats=pd.read_csv(o/"analysis/feature_statistics_clean.csv")
    proto=df.PROTOCOL.value_counts()
    proto.rename_axis("PROTOCOL").reset_index(name="rows").to_csv(o/"analysis/protocol_counts.csv",index=False)
    details={
       "constant_features_full":stats.loc[stats.unique<=1,"feature"].tolist(),
       "missing_cells":int(pd.read_csv(o/"analysis/quality_numeric.csv")["missing"].sum()),
       "non_numeric_cells":int(pd.read_csv(o/"analysis/quality_numeric.csv")["non_numeric"].sum()),
       "infinite_cells":int(pd.read_csv(o/"analysis/quality_numeric.csv")["infinite"].sum()),
       "negative_numeric_cells":int(pd.read_csv(o/"analysis/quality_numeric.csv")["negative"].sum()),
       "zero_duration_pct":float(df.FLOW_DURATION_MILLISECONDS.eq(0).mean()*100),
       "packet_bin_sum_gt_in_out_pct":m["diagnostics"]["packet_bin_sum_gt_in_out"]/len(df)*100,
       "longest_eq_max_ip_len_all_rows":bool(df.LONGEST_FLOW_PKT.eq(df.MAX_IP_PKT_LEN).all()),
       "longest_eq_max_ip_len_train":bool(df.loc[split=="train","LONGEST_FLOW_PKT"].eq(df.loc[split=="train","MAX_IP_PKT_LEN"]).all()),
       "icmp_fields_nonzero_when_protocol_not_1":int(((df.PROTOCOL!=1)&((df.ICMP_TYPE!=0)|(df.ICMP_IPV4_TYPE!=0))).sum()),
       "dictionary_duration_descriptions_identical":bool(dict_df.set_index("Feature").loc["DURATION_IN","Description"]==dict_df.set_index("Feature").loc["DURATION_OUT","Description"]),
       "high_correlation_pairs_ge_0_90":len(pd.read_csv(o/"analysis/train_high_correlations.csv")),
       "correlation_sample_n":min(100000,int((split=="train").sum())),
       "attack_fraction_by_split":{s:float(df.loc[split==s,"Label"].mean()*100) for s in ["train","validation","test"]}
    }
    details["dictionary_iat_dst_descriptions_identical"]=len(set(dict_df.set_index("Feature").loc[["DST_TO_SRC_IAT_MIN","DST_TO_SRC_IAT_MAX","DST_TO_SRC_IAT_AVG","DST_TO_SRC_IAT_STDDEV"],"Description"].str.replace("  "," ")))==1
    dates=pd.to_datetime(df.FLOW_START_MILLISECONDS,unit="ms",utc=True).dt.strftime("%Y-%m-%d")
    pd.DataFrame({"date_utc":dates,"Attack":df.Attack.astype(str),"split":split}).groupby(["date_utc","Attack","split"]).size().reset_index(name="rows").to_csv(o/"analysis/daily_class_counts.csv",index=False)
    prep=json.loads((o/"analysis/preprocessing.json").read_text(encoding="utf-8"))
    fill_rows=[]
    for c in prep["model_features"]:
        for subset in ["train","validation","test"]:
            count=int(df.loc[split==subset,c].isna().sum())
            if count:
                fill_rows.append({"feature":c,"split":subset,"imputed_cells":count,
                                  "train_median":prep["train_medians"][c]})
    pd.DataFrame(fill_rows,columns=["feature","split","imputed_cells","train_median"]).to_csv(o/"analysis/imputation_by_feature_split.csv",index=False)
    affected=sorted({r["feature"] for r in fill_rows})
    checked=0
    for c in affected:
        assert float(df.loc[split=="train",c].median())==prep["train_medians"][c]
    for subset in ["train","validation","test"]:
        for exported in pd.read_csv(o/f"data/{subset}.csv.gz",usecols=["source_row_id"]+affected,chunksize=100000):
            original=df.loc[exported.source_row_id.to_numpy()-1,affected]
            for c in affected:
                missing=original[c].isna().to_numpy()
                actual=exported[c].to_numpy(dtype=float)
                assert np.all(actual[missing]==prep["train_medians"][c]), "Incorrect imputed value"
                assert np.allclose(actual[~missing],original[c].to_numpy(dtype=float)[~missing],rtol=1e-12,atol=1e-12), "Finite source values changed"
                checked+=int(missing.sum())
    assert checked==sum(r["imputed_cells"] for r in fill_rows)
    dump({"status":"passed","imputed_cells_checked":checked,"features":affected,
          "train_medians_recomputed":True,"finite_original_values_preserved":True},o/"analysis/imputation_validation.json")
    dump(details,o/"analysis/details.json")
    log(json.dumps(details,ensure_ascii=False,indent=2))
if __name__=="__main__":main()

