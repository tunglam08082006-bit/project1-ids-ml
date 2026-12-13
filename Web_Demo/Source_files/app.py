from pathlib import Path

import numpy as np
import pandas as pd
import streamlit as st

import ids_core as core

APP_DIR = Path(__file__).resolve().parent
MODEL_DIR = APP_DIR / 'models'
DEMO_FILES = sorted(p for p in (APP_DIR / 'data').glob('*') if p.name.lower().endswith(('.csv', '.csv.gz')))
MAX_ROWS_SHOWN = 1000

st.set_page_config(page_title='Project 1 — Phát hiện xâm nhập & cảnh báo sai', layout='wide')


@st.cache_resource(show_spinner='Đang nạp mô hình...')
def get_models(model_dir: str, version: float):
    return core.load_models(model_dir)


def fmt_pct(x, digits=2):
    return '—' if x is None or (isinstance(x, float) and np.isnan(x)) else f'{100 * x:.{digits}f}%'


def fmt_int(x):
    return f'{int(x):,}'.replace(',', '.')


def download(df: pd.DataFrame, label: str, name: str, key: str):
    st.download_button(label, df.to_csv(index=False).encode('utf-8-sig'), file_name=name, mime='text/csv', key=key)


st.sidebar.title('Thiết lập')
if not (MODEL_DIR / 'metadata.json').is_file():
    st.error(f'Không tìm thấy mô hình trong {MODEL_DIR}. Hãy giải nén goi_mo_hinh.zip vào thư mục chương trình.')
    st.stop()
models, meta, model_warnings = get_models(str(MODEL_DIR), (MODEL_DIR / 'metadata.json').stat().st_mtime)
if not models:
    st.error('Không nạp được mô hình nào: ' + ' '.join(model_warnings))
    st.stop()

names = list(models)
default = meta.get('default_model', names[0])
name = st.sidebar.selectbox('Mô hình', names, index=names.index(default) if default in names else 0,
                            format_func=lambda n: f"{n} — {models[n].info.get('role', '')}")
lm = models[name]
for w in model_warnings:
    st.sidebar.caption('ℹ️ ' + w)

threshold = st.sidebar.slider('Ngưỡng cảnh báo (điểm ≥ ngưỡng → cảnh báo)', 0.0, 1.0, float(lm.threshold), 0.01,
                              key=f'thr_{name}')
st.sidebar.caption(f'Ngưỡng chọn trên validation: **{lm.threshold:.4f}** ({lm.info.get("threshold_rule", "")}). '
                   'Tăng ngưỡng → ít cảnh báo sai hơn nhưng dễ bỏ sót tấn công.')

source = st.sidebar.radio('Dữ liệu đầu vào', ['File demo', 'Tải file CSV lên', 'Đường dẫn file trên máy'])
read_mode = st.sidebar.radio('Cách đọc file', ['Đọc toàn bộ', 'Lấy mẫu ngẫu nhiên N flow (file lớn)', 'Chỉ đọc N dòng đầu'],
                             help='File vài GB: chọn "Lấy mẫu ngẫu nhiên". Chương trình đọc file theo từng phần '
                                  '500.000 dòng và giữ lại N flow ngẫu nhiên trải đều cả file, nên không tốn nhiều RAM.')
n_value = None
if read_mode != 'Đọc toàn bộ':
    n_value = int(st.sidebar.number_input('N (số flow)', min_value=10_000, value=1_000_000, step=100_000))
nrows = n_value if read_mode == 'Chỉ đọc N dòng đầu' else None
sample = n_value if read_mode.startswith('Lấy mẫu') else None
USECOLS = core.needed_columns(models)


def make_loader(src):
    def _load():
        if sample:
            bar = st.progress(0.0, text='Đang đọc và lấy mẫu...')
            def prog(total):
                bar.progress(min(0.99, (total % 10_000_000) / 10_000_000), text=f'Đã đọc {total:,} dòng...'.replace(',', '.'))
            df_ = core.read_flows(src, sample=sample, usecols=USECOLS, progress=prog)
            bar.empty()
            return df_
        return core.read_flows(src, nrows, usecols=USECOLS)
    return _load


data_key, loader = None, None
if source == 'File demo':
    if DEMO_FILES:
        demo = st.sidebar.selectbox('Chọn file demo', DEMO_FILES, format_func=lambda p: p.name)
        data_key, loader = ('demo', str(demo), read_mode, n_value), make_loader(demo)
    else:
        st.sidebar.warning('Không có file demo trong thư mục data/.')
elif source == 'Tải file CSV lên':
    up = st.sidebar.file_uploader('File CSV NetFlow (định dạng NetFlow v3, tối đa 1 GB)', type=['csv', 'gz', 'zip'])
    st.sidebar.caption('File lớn hơn 1 GB: dùng "Đường dẫn file trên máy".')
    if up is not None:
        data_key, loader = ('upload', up.name, up.size, read_mode, n_value), make_loader(up)
else:
    path = st.sidebar.text_input('Đường dẫn đầy đủ tới file CSV', placeholder=r'D:\data\NF-CSE-CIC-IDS2018-v3.csv')
    if path:
        p = Path(path.strip().strip('"'))
        if p.is_file():
            size_gb = p.stat().st_size / 1e9
            if size_gb > 1 and read_mode == 'Đọc toàn bộ':
                st.sidebar.warning(f'File {size_gb:.1f} GB: đọc toàn bộ cần nhiều RAM (khoảng {size_gb * 2:.0f} GB trở lên). '
                                   'Nên chọn "Lấy mẫu ngẫu nhiên N flow".')
            data_key, loader = ('path', str(p), p.stat().st_mtime, read_mode, n_value), make_loader(p)
        else:
            st.sidebar.error('Không tìm thấy file này.')

st.title('Phát hiện xâm nhập từ Network Flow & phân tích cảnh báo sai')
st.caption(f"{meta.get('project', '')} · {meta.get('author', '')} · Dữ liệu: {meta.get('dataset', '')}")

if loader is None:
    st.info('Chọn dữ liệu ở thanh bên trái để bắt đầu. "File demo" là 100.000 flow ngẫu nhiên của ngày kiểm thử 18/02/2015, có nhãn.')
    st.stop()

ss = st.session_state
if ss.get('data_key') != data_key:
    try:
        with st.spinner('Đang đọc file CSV...'):
            ss.df = loader()
        ss.data_key = data_key
        ss.pop('res_key', None)
    except Exception as e:
        st.error(f'Không đọc được file: {e}')
        st.stop()
df = ss.df
if df.attrs.get('tong_so_dong_trong_file'):
    st.caption(f"Đã lấy mẫu ngẫu nhiên {len(df):,} flow từ {df.attrs['tong_so_dong_trong_file']:,} flow trong file.".replace(',', '.'))

missing = core.check_columns(df, lm.features)
if missing:
    st.error('File thiếu các cột mà mô hình cần: ' + ', '.join(missing))
    st.stop()

res_key = (data_key, name, threshold)
if ss.get('res_key') != res_key:
    with st.spinner(f'Đang phân loại {fmt_int(len(df))} flow bằng {name}...'):
        ss.res, ss.info = core.classify(df, lm, threshold)
    ss.res_key = res_key
res, info = ss.res, ss.info
labelled = 'ket_qua' in res
m = core.metrics(res)
a = core.alert_summary(res)

if info['o_thieu_hoac_inf']:
    st.caption(f"Đã điền median (học trên train) cho {fmt_int(info['o_thieu_hoac_inf'])} ô thiếu/Inf trong các cột mô hình dùng.")
if labelled and 'FLOW_START_MILLISECONDS' in df:
    days = pd.to_datetime(pd.to_numeric(df.FLOW_START_MILLISECONDS, errors='coerce'), unit='ms', utc=True).dt.strftime('%d/%m/%Y')
    train_days = {'22/01/2015', '23/01/2015'}
    share = float(days.isin(train_days).mean())
    if share > 0:
        st.warning(f'{share:.0%} số flow thuộc ngày 22–23/01/2015 — đây là dữ liệu mô hình đã dùng để huấn luyện/chọn cấu hình. '
                   'Chỉ số trên phần này lạc quan hơn thực tế; chỉ số trung thực là trên ngày 18/02/2015.')

tabs = st.tabs(['📊 Tổng quan', '🚨 Cảnh báo', '❌ Phân loại sai', '🔍 Giải thích quyết định', '⚖️ So sánh mô hình', '⚙️ Mô hình'])

with tabs[0]:
    c = st.columns(4)
    c[0].metric('Số flow', fmt_int(a['flows']))
    c[1].metric('Số cảnh báo', fmt_int(a['canh_bao']))
    c[2].metric('Tỷ lệ cảnh báo', fmt_pct(a['ty_le_canh_bao']))
    c[3].metric('Ngưỡng', f'{threshold:.2f}')
    if labelled:
        st.subheader('Chỉ số đánh giá (file có nhãn)')
        c = st.columns(5)
        c[0].metric('Precision', f"{m['precision']:.4f}")
        c[1].metric('Recall', f"{m['recall']:.4f}")
        c[2].metric('F1-score', f"{m['f1']:.4f}")
        c[3].metric('FPR', fmt_pct(m['fpr'], 4))
        c[4].metric('FPR Benign khó', fmt_pct(m.get('fpr_benign_kho')),
                    help='FPR trên các flow Benign có IP nguồn ngoài 59.166.0.x — nhóm dễ bị báo nhầm.')
        c = st.columns(5)
        c[0].metric('Cảnh báo sai (FP)', fmt_int(m['FP']))
        c[1].metric('Bỏ sót (FN)', fmt_int(m['FN']))
        c[2].metric('Phát hiện đúng (TP)', fmt_int(m['TP']))
        c[3].metric('FP / 100.000 Benign', f"{m['fp_moi_100k_benign']:.1f}")
        c[4].metric('Accuracy', f"{m['accuracy']:.4f}", help='Chỉ số phụ: Benign chiếm đa số nên Accuracy luôn cao.')
        st.markdown('**Ma trận nhầm lẫn**')
        st.dataframe(pd.DataFrame({'Dự đoán Benign': [m['TN'], m['FN']], 'Dự đoán Attack (cảnh báo)': [m['FP'], m['TP']]},
                                  index=['Thực tế Benign', 'Thực tế Attack']))
    else:
        st.info('File không có cột Label nên chỉ thống kê cảnh báo, không tính được Precision/Recall/FPR.')
    st.markdown('**Phân bố điểm dự đoán** (điểm càng cao càng giống tấn công)')
    st.bar_chart(core.score_histogram(res))

with tabs[1]:
    alerts = res[res.canh_bao]
    st.markdown(f'**{fmt_int(len(alerts))} cảnh báo** trên {fmt_int(len(res))} flow. Bảng xếp theo điểm giảm dần '
                f'(hiển thị tối đa {MAX_ROWS_SHOWN}).')
    show_cols = [c for c in core.DISPLAY_COLS if c in df]
    table = pd.concat([df.loc[alerts.index, show_cols], alerts[[c for c in ['diem_attack', 'ket_qua', 'loai_tan_cong']
                                                                 if c in alerts]]], axis=1)
    table = table.sort_values('diem_attack', ascending=False)
    st.dataframe(table.head(MAX_ROWS_SHOWN))
    download(table, 'Tải toàn bộ cảnh báo (CSV)', f'canh_bao_{name}.csv', 'dl_alerts')
    st.subheader('Gộp cảnh báo thành sự cố')
    window = st.select_slider('Cửa sổ gộp (giây)', options=[10, 30, 60, 120, 300, 600], value=60,
                              help='Các cảnh báo cùng IP nguồn, cùng IP đích, trong cùng một cửa sổ thời gian được tính là một sự cố.')
    inc, s = core.incidents(df, res, window)
    if not s:
        st.info('File thiếu cột IP hoặc FLOW_START_MILLISECONDS nên không gộp được.')
    else:
        c = st.columns(4)
        c[0].metric('Cảnh báo (flow)', fmt_int(s['canh_bao_flow']))
        c[1].metric('Sự cố sau khi gộp', fmt_int(s['su_co']),
                    delta=f"-{1 - s['su_co'] / max(s['canh_bao_flow'], 1):.0%}" if s['canh_bao_flow'] else None,
                    delta_color='inverse')
        if 'su_co_gia' in s:
            c[2].metric('Sự cố giả', fmt_int(s['su_co_gia']), help=f"Từ {fmt_int(s['fp_flow'])} flow cảnh báo sai (FP).")
            c[3].metric('Sự cố tấn công phát hiện được',
                        f"{fmt_int(s['su_co_tan_cong_phat_hien'])}/{fmt_int(s['su_co_tan_cong'])}",
                        help='Một sự cố tấn công được tính là phát hiện nếu có ít nhất một flow của nó bị cảnh báo.')
        if df.attrs.get('tong_so_dong_trong_file') or source == 'File demo':
            st.caption('Dữ liệu đang là mẫu ngẫu nhiên nên các flow cùng sự cố bị thưa đi; trên toàn bộ dữ liệu, tỷ lệ gộp sẽ cao hơn.')
        st.dataframe(inc.head(MAX_ROWS_SHOWN))
        download(inc, 'Tải danh sách sự cố (CSV)', f'su_co_{name}.csv', 'dl_incidents')
    st.subheader('Thống kê cảnh báo theo nhóm')
    c = st.columns(2)
    for i, (col, title) in enumerate([('src_subnet', 'Subnet nguồn'), ('dst_subnet', 'Subnet đích'),
                                      ('giao_thuc', 'Giao thức'), ('dich_vu', 'Dịch vụ (theo cổng đích)')]):
        with c[i % 2]:
            st.markdown(f'**{title}**')
            st.dataframe(core.group_table(res, col).round(3))
    st.markdown('**Số cảnh báo theo dịch vụ**')
    st.bar_chart(core.group_table(res, 'dich_vu', top=12)[['canh_bao']])

with tabs[2]:
    if not labelled:
        st.info('Cần file có cột Label/Attack để xác định các trường hợp phân loại sai.')
    else:
        st.markdown(f"**{fmt_int(m['FP'])} cảnh báo sai (FP)** — Benign bị báo là tấn công · "
                    f"**{fmt_int(m['FN'])} bỏ sót (FN)** — tấn công không bị phát hiện.")
        c = st.columns(3)
        for i, (col, title) in enumerate([('src_subnet', 'FP theo subnet nguồn'), ('giao_thuc', 'FP theo giao thức'),
                                          ('dich_vu', 'FP theo dịch vụ')]):
            with c[i]:
                st.markdown(f'**{title}**')
                t = core.group_table(res, col, mask=res.nhan_that == 0)
                st.dataframe(t[['so_flow', 'FP', 'ty_le_FP_trong_Benign_%']].round(3) if not t.empty else t)
        st.subheader('Recall theo loại tấn công')
        rec = core.per_attack_recall(res)
        st.dataframe(rec.round(4))
        st.bar_chart(rec[['bo_sot']])
        show_cols = [c for c in core.DISPLAY_COLS if c in df]
        fp = pd.concat([df.loc[res.ket_qua == 'FP', show_cols], res.loc[res.ket_qua == 'FP', ['diem_attack']]], axis=1)
        fn = pd.concat([df.loc[res.ket_qua == 'FN', show_cols], res.loc[res.ket_qua == 'FN', ['diem_attack', 'loai_tan_cong']]], axis=1)
        st.subheader('Danh sách cảnh báo sai (FP)')
        st.dataframe(fp.sort_values('diem_attack', ascending=False).head(MAX_ROWS_SHOWN))
        download(fp, 'Tải danh sách FP (CSV)', f'FP_{name}.csv', 'dl_fp')
        st.subheader('Danh sách tấn công bị bỏ sót (FN)')
        st.dataframe(fn.sort_values('diem_attack').head(MAX_ROWS_SHOWN))
        download(fn, 'Tải danh sách FN (CSV)', f'FN_{name}.csv', 'dl_fn')

with tabs[3]:
    if lm.model.kind != 'tree_json':
        st.info(f'{name} gồm nhiều cây nên không có một luật duy nhất để hiển thị. Chọn mô hình DecisionTree ở thanh bên '
                'để xem từng flow được quyết định thế nào. Dưới đây là độ quan trọng đặc trưng của mô hình này.')
        st.bar_chart(core.top_importances(lm))
    else:
        groups = ['Tất cả flow', 'Cảnh báo'] + (['FP — cảnh báo sai', 'FN — bỏ sót', 'TP', 'TN'] if labelled else [])
        g = st.selectbox('Chọn nhóm flow', groups, index=2 if labelled and m['FP'] else 0)
        mask = {'Tất cả flow': pd.Series(True, index=res.index), 'Cảnh báo': res.canh_bao}
        if labelled:
            mask.update({'FP — cảnh báo sai': res.ket_qua == 'FP', 'FN — bỏ sót': res.ket_qua == 'FN',
                         'TP': res.ket_qua == 'TP', 'TN': res.ket_qua == 'TN'})
        idx = res.index[mask[g]]
        if len(idx) == 0:
            st.info('Nhóm này không có flow nào.')
        else:
            k = st.number_input(f'Flow thứ mấy trong nhóm (1–{len(idx)})', 1, len(idx), 1)
            row = idx[int(k) - 1]
            pos = res.index.get_loc(row)
            r = res.loc[row]
            verdict = 'CẢNH BÁO (Attack)' if r.canh_bao else 'Bình thường (Benign)'
            truth = f" · nhãn thật: **{'Attack — ' + str(r.loai_tan_cong) if r.nhan_that == 1 else 'Benign'}** ({r.ket_qua})" if labelled else ''
            st.markdown(f'Dòng **{row + 2}** trong file · điểm **{r.diem_attack:.4f}** → **{verdict}**{truth}')
            st.dataframe(df.loc[[row], [c for c in core.DISPLAY_COLS if c in df]])
            path = lm.model.explain(ss.info['X'][pos])
            st.markdown('**Đường đi qua cây quyết định** (mỗi dòng là một điều kiện mà flow thỏa mãn):')
            st.dataframe(path.round(4))
            leaf = path.iloc[-1]
            st.markdown(f"Kết luận ở lá: trong dữ liệu train có **{fmt_int(leaf.so_flow_train_tai_nut)} flow** rơi vào lá này, "
                        f"khoảng **{fmt_int(leaf.uoc_tinh_so_flow_attack_train)}** là Attack (tỷ lệ thô **{leaf.ty_le_attack_tho:.3f}**); "
                        f"điểm Attack có trọng số = **{leaf.diem_attack_co_trong_so:.3f}** (đây là điểm so với ngưỡng).")
            st.caption(f"`diem_attack_co_trong_so` là tỷ lệ Attack sau khi nhân trọng số lớp Attack = {lm.model.weight_attack:g} lúc huấn luyện, "
                       "không phải xác suất đã hiệu chỉnh. `ty_le_attack_tho` là tỷ lệ flow Attack thật trong dữ liệu train tại nút, "
                       "quy đổi bằng raw = q / (w + (1 − w)·q).")
        st.markdown('**Độ quan trọng đặc trưng của cây**')
        st.bar_chart(core.top_importances(lm))

with tabs[4]:
    st.markdown(f'So sánh **{len(models)} mô hình** trên cùng dữ liệu đang chọn, mỗi mô hình ở **ngưỡng mặc định** '
                '(chọn trên validation). Ngưỡng kéo ở thanh bên chỉ áp dụng cho các tab khác.')
    missing_models = [n for n in meta.get('models', {}) if n not in models]
    if missing_models:
        st.caption('Chưa có trong chương trình: ' + ', '.join(missing_models) + ' — chạy notebook xuất mô hình trên Colab để bổ sung.')
    cmp_key = (data_key, tuple(models))
    if ss.get('cmp_key') != cmp_key:
        with st.spinner(f'Đang chạy {len(models)} mô hình trên {fmt_int(len(df))} flow...'):
            ss.cmp_table, ss.cmp_class = core.compare_models(df, models)
        ss.cmp_key = cmp_key
    tbl, pcl = ss.cmp_table, ss.cmp_class
    show = tbl.drop(columns=['vai_tro']).copy()
    fmt = {c: '{:.5f}' for c in ('precision', 'recall', 'f1') if c in show}
    fmt.update({c: '{:.4%}' for c in ('fpr',) if c in show})
    fmt.update({c: '{:.2%}' for c in ('fpr_benign_kho', 'ty_le_canh_bao') if c in show})
    fmt.update({'nguong': '{:.4f}', 'fp_moi_100k_benign': '{:.1f}'} if 'fp_moi_100k_benign' in show else {'nguong': '{:.4f}'})
    st.dataframe(show.style.format(fmt))
    if 'FP' in tbl:
        c = st.columns(2)
        with c[0]:
            st.markdown('**Cảnh báo sai (FP)** — càng thấp càng ít báo nhầm')
            st.bar_chart(tbl[['FP']])
        with c[1]:
            st.markdown('**Tấn công bị bỏ sót (FN)** — càng thấp càng ít bỏ sót')
            st.bar_chart(tbl[['FN']])
        best_fp, best_fn = tbl.FP.idxmin(), tbl.FN.idxmin()
        st.markdown(f'Ít cảnh báo sai nhất: **{best_fp}** ({fmt_int(tbl.FP.min())} FP). '
                    f'Ít bỏ sót nhất: **{best_fn}** ({fmt_int(tbl.FN.min())} FN). '
                    + ('Hai tiêu chí cho hai mô hình khác nhau — đây là đánh đổi giữa "ít báo nhầm" và "ít bỏ sót".'
                       if best_fp != best_fn else 'Một mô hình tốt nhất ở cả hai tiêu chí trên dữ liệu này.'))
        if not pcl.empty:
            st.markdown('**Recall theo loại tấn công**')
            st.dataframe(pcl.style.format('{:.4f}'))
        download(show.reset_index(), 'Tải bảng so sánh (CSV)', 'so_sanh_mo_hinh.csv', 'dl_cmp')
    else:
        st.info('File không có nhãn: chỉ so sánh được số cảnh báo của từng mô hình.')
        st.bar_chart(tbl[['canh_bao']])

with tabs[5]:
    info_m = lm.info
    st.markdown(f"**{name}** — {info_m.get('role', '')}")
    st.markdown(f"- Đặc trưng đầu vào: **{len(lm.features)}** · ngưỡng mặc định **{lm.threshold:.4f}** "
                f"(quy tắc `{info_m.get('threshold_rule')}`, chọn trên validation)\n"
                f"- Trọng số lớp Attack: {info_m.get('weight_attack')} · nhóm đặc trưng bỏ: {', '.join(info_m.get('dropped_groups') or []) or 'không'}\n"
                f"- Tham số: `{info_m.get('params')}`\n"
                f"- Khớp kết quả tuần 8–9 khi huấn luyện lại: {'có' if info_m.get('matches_week8_9') else 'không'}")
    s = meta.get('setup', {})
    st.markdown('**Thiết lập huấn luyện**\n' + '\n'.join(f'- {v}' for v in s.values()))
    mt = info_m.get('metrics', {})
    if mt:
        st.markdown('**Chỉ số lúc xuất mô hình** (toàn bộ validation ngày 22–23/01 và test ngày 18/02/2015, ngưỡng mặc định)')
        st.dataframe(pd.DataFrame(mt).T[['precision', 'recall', 'f1', 'fpr', 'fp', 'fn', 'fp_per_100k_benign',
                                         'hard_benign_fpr', 'pr_auc']].astype(float).round(6))
    with st.expander('Danh sách đặc trưng và median dùng để điền giá trị thiếu'):
        st.dataframe(pd.DataFrame({'median_train': lm.medians}))
    with st.expander('Phiên bản thư viện lúc xuất'):
        st.json(meta.get('versions', {}))
