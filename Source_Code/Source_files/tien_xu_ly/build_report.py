import argparse, html, json, math, re
from pathlib import Path
import numpy as np
import pandas as pd
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,Table,TableStyle,PageBreak
from reportlab.graphics.shapes import Drawing,Rect,Line,String,PolyLine
from reportlab.graphics import renderPDF,renderSVG
import pypdfium2

P=argparse.ArgumentParser()
P.add_argument("--output",required=True)
P.add_argument("--font-dir",default="C:/Windows/Fonts")
args=P.parse_args();O=Path(args.output)
for sub in ["figures","work/render"]: (O/sub).mkdir(parents=True,exist_ok=True)
for n,f in [("Arial","arial.ttf"),("Arial-Bold","arialbd.ttf"),("Arial-Italic","ariali.ttf")]:
    pdfmetrics.registerFont(TTFont(n,str(Path(args.font_dir)/f)))
pdfmetrics.registerFontFamily("Arial",normal="Arial",bold="Arial-Bold",italic="Arial-Italic",boldItalic="Arial-Bold")
NAVY=colors.HexColor("#17334F");BLUE=colors.HexColor("#2275A5")
ORANGE=colors.HexColor("#C9762A");TEAL=colors.HexColor("#21857B")
GRAY=colors.HexColor("#536574");PALE=colors.HexColor("#EDF3F7");GRID=colors.HexColor("#D5DEE5")
W=495
m=json.loads((O/"analysis/manifest.json").read_text(encoding="utf-8"))
d=json.loads((O/"analysis/details.json").read_text(encoding="utf-8"))
prep=json.loads((O/"analysis/preprocessing.json").read_text(encoding="utf-8"))
checks=json.loads((O/"analysis/validation_checks.json").read_text(encoding="utf-8"))
assert checks["status"]=="passed"
cls=pd.read_csv(O/"analysis/class_counts_clean.csv")
spl=pd.read_csv(O/"analysis/class_counts_by_split.csv")
summary=pd.read_csv(O/"analysis/split_summary.csv")
amb=pd.read_csv(O/"analysis/ambiguity_by_class.csv")
corr=pd.read_csv(O/"analysis/train_high_correlations.csv")
stats=pd.read_csv(O/"analysis/feature_statistics_clean.csv")
hist=pd.read_csv(O/"analysis/train_log_histograms.csv")

def n(x):return f"{int(x):,}".replace(",",".")
def pct(x,nd=2):return f"{float(x):.{nd}f}".replace(".",",")
def txt(dr,x,y,text,size=9,color=NAVY,bold=False,anchor="start"):
    dr.add(String(x,y,str(text),fontName="Arial-Bold" if bold else "Arial",fontSize=size,fillColor=color,textAnchor=anchor))
def savefig(dr,name):
    renderSVG.drawToFile(dr,str(O/f"figures/{name}.svg"))
    tmp=O/f"work/{name}.pdf";renderPDF.drawToFile(dr,str(tmp))
    doc=pypdfium2.PdfDocument(str(tmp))
    im=doc[0].render(scale=2.5).to_pil()
    im.save(O/f"figures/{name}.png")
    doc.close()
    return dr

styles={
    "title":ParagraphStyle("title",fontName="Arial-Bold",fontSize=18,leading=23,textColor=NAVY,spaceAfter=15),
    "h":ParagraphStyle("h",fontName="Arial-Bold",fontSize=11.2,leading=15,textColor=NAVY,spaceBefore=9,spaceAfter=5),
    "p":ParagraphStyle("p",fontName="Arial",fontSize=9.5,leading=14,textColor=NAVY,spaceAfter=7),
    "small":ParagraphStyle("small",fontName="Arial",fontSize=8,leading=11,textColor=GRAY,spaceAfter=6),
    "note":ParagraphStyle("note",fontName="Arial",fontSize=9.2,leading=13.5,textColor=NAVY,backColor=PALE,borderPadding=9,spaceBefore=5,spaceAfter=13),
    "cell":ParagraphStyle("cell",fontName="Arial",fontSize=8.4,leading=11.8,textColor=NAVY),
    "head":ParagraphStyle("head",fontName="Arial-Bold",fontSize=8.5,leading=11.8,textColor=colors.white)}
pages=[]
def page(title,blocks):pages.append((title,blocks))
def p(x):return ("p",x)
def h(x):return ("h",x)
def note(x):return ("note",x)
def small(x):return ("small",x)
def tab(headers,rows,widths):return ("table",headers,rows,widths)
def fig(x,name,caption):return ("fig",x,name,caption)

from datetime import datetime
from zoneinfo import ZoneInfo

date_text=datetime.now(ZoneInfo('Asia/Bangkok')).strftime('%d/%m/%Y')
total=m['clean_rows']; nf=m['feature_count']; nc=len(m['baseline_candidates']); nm=m['model_feature_count']
benign=int(cls.loc[cls.Attack=='Benign','count'].iloc[0]); attack=total-benign
q=pd.read_csv(O/'analysis/quality_numeric.csv')
fill_table=pd.read_csv(O/'analysis/imputation_by_feature_split.csv')
zero=pd.read_csv(O/'analysis/train_zero_values.csv')
train=summary.loc[summary.split=='train'].iloc[0]
catalog=pd.read_csv(O/'analysis/feature_catalog.csv')
diag=m['diagnostics']

def horizontal_counts():
    dr=Drawing(W,270)
    txt(dr,0,254,'Số flow theo nhãn (trục log10)',11,bold=True)
    left=111; span=305; top=228
    upper=math.ceil(math.log10(max(cls['count']))*2)/2
    for k in range(math.floor(upper)+1):
        x=left+span*k/upper; dr.add(Line(x,27,x,238,strokeColor=GRID,strokeWidth=.5))
        txt(dr,x,12,'10^'+str(k),7,GRAY,anchor='middle')
    for i,r in cls.iterrows():
        y=top-i*20
        txt(dr,left-8,y,r.Attack,8.3,anchor='end')
        width=span*math.log10(max(1,r['count']))/upper
        dr.add(Rect(left,y-2,width,11,fillColor=BLUE if r.Attack=='Benign' else ORANGE,strokeColor=None))
        txt(dr,left+width+5,y,n(r['count']),8)
    return savefig(dr,'01_class_distribution')

def splits_figure():
    dr=Drawing(W,255)
    txt(dr,0,240,'Tỷ lệ chia trong từng lớp',11,bold=True)
    for i,r in spl.iterrows():
        y=214-i*19; x=112
        txt(dr,104,y+3,r.Attack,8.3,anchor='end')
        for col,color in zip(['train','validation','test'],[BLUE,TEAL,ORANGE]):
            width=r[col]/r.total*377
            dr.add(Rect(x,y,width,12,fillColor=color,strokeColor=None))
            txt(dr,x+width/2,y+3,pct(r[col]/r.total*100,1)+'%',7,colors.white,anchor='middle');x+=width
    for j,(name,color) in enumerate(zip(['Train','Validation','Test'],[BLUE,TEAL,ORANGE])):
        x=115+j*118;dr.add(Rect(x,7,9,9,fillColor=color,strokeColor=None));txt(dr,x+14,8,name,8)
    return savefig(dr,'02_split_by_class')

def distributions(features,name,title):
    rows=math.ceil(len(features)/2);height=rows*150+40
    dr=Drawing(W,height)
    txt(dr,0,height-15,title,11,bold=True)
    for j,f in enumerate(features):
        x=32+(j%2)*252;y=height-130-(j//2)*150;pw=198;ph=88
        data=hist[hist.feature==f];xmax=float(data.log10_upper.max())
        ymax=max(10,math.ceil(float((data['count']/data.class_n*100).max())/10)*10)
        txt(dr,x,y+ph+13,f,8,bold=True)
        for k in range(3):
            yy=y+k*ph/2;dr.add(Line(x,yy,x+pw,yy,strokeColor=GRID,strokeWidth=.5))
            txt(dr,x-5,yy-2,str(round(k*ymax/2)),7,GRAY,anchor='end')
        for val in np.linspace(0,xmax,5): txt(dr,x+pw*val/xmax,y-12,f'{val:g}',7,GRAY,anchor='middle')
        for lab,color in [(0,BLUE),(1,ORANGE)]:
            points=[]
            for _,r in data[data.Label==lab].iterrows():
                points.extend([x+(r.log10_lower+r.log10_upper)/2/xmax*pw,y+r['count']/r.class_n*100/ymax*ph])
            dr.add(PolyLine(points,strokeColor=color,strokeWidth=1.2))
        txt(dr,x+pw/2,y-25,'log10(1 + giá trị gốc)',7.2,GRAY,anchor='middle')
    txt(dr,0,10,'Y: % trong từng lớp, mỗi khoảng log rộng 0,25.',7.5,GRAY)
    for j,(label,color) in enumerate([('Benign',BLUE),('Attack',ORANGE)]):
        dr.add(Line(363+j*65,14,375+j*65,14,strokeColor=color,strokeWidth=2));txt(dr,378+j*65,11,label,7.3)
    return savefig(dr,name)

def zero_figure():
    dr=Drawing(W,237);txt(dr,0,221,'10 đầu vào có tỷ lệ giá trị 0 cao nhất trên train',10.5,bold=True)
    for j,(_,r) in enumerate(zero.nlargest(10,'zero_pct').iloc[::-1].iterrows()):
        y=25+j*18;txt(dr,230,y+2,r.feature,7.1,anchor='end')
        width=r.zero_pct*1.93;dr.add(Rect(237,y,width,10,fillColor=TEAL,strokeColor=None))
        txt(dr,242+width,y+1,pct(r.zero_pct)+'%',7.5)
    return savefig(dr,'05_train_zero_values')

fig1=horizontal_counts();fig2=splits_figure()
fig3=distributions(['IN_BYTES','OUT_BYTES','IN_PKTS','FLOW_DURATION_MILLISECONDS'],'03_train_distributions','Phân bố lưu lượng và thời lượng trên train')
fig4=distributions(['SRC_TO_DST_IAT_AVG','DST_TO_SRC_IAT_AVG'],'04_train_iat','Phân bố IAT trung bình trên train')
fig5=zero_figure()
fig6=Drawing(W,200)
txt(fig6,0,184,'Các cặp tương quan cao trên train',11,bold=True)
for j,(_,r) in enumerate(corr.head(6).iloc[::-1].iterrows()):
    y=30+j*25
    txt(fig6,0,y+6,r.feature_a+' / '+r.feature_b,7.1)
    fig6.add(Rect(350,y,105*abs(r.spearman),10,fillColor=BLUE,strokeColor=None))
    txt(fig6,461,y+1,pct(r.spearman,3),7.2)
savefig(fig6,'06_train_correlations')

page('Tuần 4-5 | Dữ liệu NF-UNSW-NB15-v3',[
p('<b>Project 1 - Hoàng Tùng Lâm - MSSV 202416541</b><br/>Ngày thực hiện: '+date_text),
p('<b>Đề tài:</b> Phân tích Network Flow ứng dụng Machine Learning nhằm phát hiện và giảm thiểu cảnh báo sai trong an ninh mạng.'),
tab(['Nội dung','Kết quả'],[
['Dữ liệu nguồn',n(m['raw_rows'])+' flow; '+str(nf)+' đặc trưng + Label, Attack'],
['Giữ lại sau kiểm tra',n(total)+' flow ('+pct(total/m['raw_rows']*100)+'%)'],
['Benign / Attack',n(benign)+' / '+n(attack)+' flow'],
['Đầu vào mô hình',str(nm)+' cột số; loại định danh và thời điểm tuyệt đối khỏi X'],
['Train / validation / test',' / '.join(n(x) for x in summary.rows)],
['Mục tiêu chia tập','60% / 20% / 20%, phân bổ nguyên nhóm liên quan'],
['Kiểm chứng đầu ra',checks['status'].upper()+' - đã đọc lại toàn bộ ba tập']],[180,315]),
h('Nội dung đã thực hiện'),
p('Kiểm tra chất lượng và nhãn; xử lý bản ghi trùng hoàn toàn; khảo sát các đầu vào giống nhau nhưng khác nhãn; chia tập theo nhóm; học tham số tiền xử lý từ train; thực hiện EDA; xuất dữ liệu, biểu đồ và báo cáo bằng mã có thể chạy lại.'),
h('Điều chỉnh khi chuyển từ v2 sang v3'),
p('V3 có thêm hai mốc thời gian tuyệt đối và tám thống kê IAT. Hai mốc thời gian được giữ trong metadata để đối chiếu, không dùng làm đầu vào baseline. Tám cột IAT được đưa vào danh sách ứng viên. Các số liệu trong báo cáo được tính lại trên file v3.'),
note('Giai đoạn này chuẩn bị dữ liệu cho tuần 6-7. Chưa huấn luyện mô hình, chưa đo FPR/Recall và chưa kết luận đã giảm cảnh báo sai.')
])

rare=cls.loc[cls.percent<.1,'Attack'].tolist()
page('1. Phân bố nhãn và lớp hiếm',[
p('Nguồn thực nghiệm: NF-UNSW-NB15-v3.csv ('+n(m['input_bytes'])+' byte) và NetFlow_v3_Features.csv. Có '+str(nf)+' đặc trưng, Label và Attack. Bảng dưới thống kê dữ liệu giữ lại sau kiểm tra.'),
tab(['Nhãn','Số flow','Tỷ lệ toàn bộ'],[[r.Attack,n(r['count']),pct(r.percent,4)+'%'] for _,r in cls.iterrows()],[230,120,145]),
fig(fig1,'01_class_distribution','Hình 1. Thanh biểu diễn log10 số flow, không phải tỷ lệ tuyến tính.'),
p('Benign chiếm '+pct(benign/total*100,4)+'%; Attack chiếm '+pct(attack/total*100,4)+'%. Quy ước khảo sát lớp hiếm: dưới 0,1% tổng số flow. Các lớp thuộc nhóm này: '+', '.join(rare)+'.'),
small('Dự đoán tất cả là Benign sẽ có Accuracy '+pct(benign/total*100)+'% nhưng Attack Recall bằng 0. Đây là phép tính từ phân bố nhãn, không phải kết quả huấn luyện.')
])

page('2. Kiểm tra chất lượng và làm sạch',[
p('Thiếu, sai kiểu số, Inf và số âm được đếm trên CSV gốc. Các chẩn đoán thời lượng, bộ đếm và ICMP bên dưới được tính sau khi loại dòng trùng hoàn toàn.'),
tab(['Hạng mục','Kết quả','Xử lý'],[
['Thiếu / sai kiểu số / Inf',' / '.join(n(d[k]) for k in ['missing_cells','non_numeric_cells','infinite_cells'])+' ô','Đổi Inf thành thiếu; median chỉ học trên train.'],
['Giá trị âm',n(d['negative_numeric_cells'])+' ô','Ghi nhận, không tự cắt đuôi.'],
['Nhãn, IP, cổng, protocol không hợp lệ',n(m['quarantined_rows'])+' dòng','Cách ly các dòng vi phạm quy tắc.'],
['Trùng hoàn toàn '+str(nf+2)+' cột',n(m['exact_duplicate_rows_removed'])+' dòng dư','Giữ lần xuất hiện đầu tiên.'],
['Cột hằng hoặc thiếu toàn bộ trên train',str(len(prep['train_constant_or_all_missing']))+' cột','Loại khỏi đầu vào mô hình.'],
['Thời lượng flow bằng 0',n(diag['zero_flow_duration'])+' ('+pct(d['zero_duration_pct'])+'%)','Giữ; số 0 không tự động là lỗi.'],
['Tổng bin gói > IN_PKTS + OUT_PKTS',n(diag['packet_bin_sum_gt_in_out'])+' ('+pct(d['packet_bin_sum_gt_in_out_pct'])+'%)','Giữ và ghi nhận khác biệt.'],
['ICMP khác 0 khi PROTOCOL khác 1',n(d['icmp_fields_nonzero_when_protocol_not_1'])+' dòng','Giữ; so sánh có/không ICMP ở tuần sau.'],
['MIN > MAX: TTL / IP packet / flow packet',' / '.join(n(diag[k]) for k in ['ttl_min_gt_max','min_ip_packet_gt_max','shortest_packet_gt_longest'])+' dòng','Không tự thay giá trị.']],[201,125,169]),
h('Giữ nguyên giá trị đáng chú ý có căn cứ'),
p('File CSV và từ điển không đủ để xác định nguyên nhân của mọi khác biệt trong bộ đếm hoặc trường giao thức. Các kiểm tra được công bố để tránh xem một giá trị lạ là lỗi chắc chắn. Không loại flow chỉ vì số byte lớn, không sửa nhãn và không tự sửa bộ đếm.'),
p('Số ô điền giá trị thực tế trong ba tập: '+n(summary.imputed_cells.sum())+'. source_row_id giữ số thứ tự dòng gốc, bắt đầu từ 1 và không tính header. Những dòng bị cách ly hoặc xóa do trùng, nếu có, được ghi riêng trong data/.'),
small('“Đã làm sạch” ở đây nghĩa là đã áp dụng các quy tắc được mô tả, không đồng nghĩa mọi trường đã được xác minh bằng gói tin gốc.')
])

page('3. Xử lý giá trị thiếu và vô hạn',[
p('Bản v3 cần xử lý giá trị thiếu và vô hạn trước khi huấn luyện. Các ô liên quan tập trung ở hai cột tốc độ byte dưới đây; không xóa toàn bộ flow chỉ vì thiếu một trong hai giá trị.'),
tab(['Cột trong CSV gốc','Thiếu','Inf'],[[r.feature,n(r.missing),n(r.infinite)] for _,r in q.loc[(q.missing>0)|(q.infinite>0)].iterrows()],[315,90,90]),
h('Trình tự thực hiện'),
p('Kiểm tra và loại bản ghi trùng hoàn toàn trước; đổi +/-Inf thành NaN; tạo nhóm và chia dữ liệu; học median trên các giá trị hữu hạn của train; dùng median đó điền cho cả ba tập. Không học median riêng từ validation hoặc test.'),
tab(['Đặc trưng','Tập','Số ô điền','Median từ train'],[[r.feature,r.split,n(r.imputed_cells),pct(r.train_median,6)] for _,r in fill_table.iterrows()],[215,85,85,110]),
p('Tổng số ô điền sau khi loại dòng trùng: '+n(summary.imputed_cells.sum())+'. Con số này khác tổng số ô thiếu/Inf của CSV gốc vì một phần nằm trên các bản ghi trùng đã bị loại. Giá trị median chính xác được lưu trong preprocessing.json, bảng trên làm tròn để trình bày.'),
p('Hai trường này được giữ trong baseline để duy trì quy trình. Khi phân tích lỗi dự đoán có thể so sánh với phương án bỏ hai trường tốc độ hoặc bổ sung cờ thiếu dữ liệu. Những phương án đó phải được lựa chọn bằng validation.'),
note('Đã kiểm tra toàn bộ đầu vào sau khi xuất đều là số hữu hạn và không có vector đầu vào cuối cùng giống hệt đi qua ranh giới các tập. Điền median là lựa chọn tiền xử lý; chưa có kết quả chứng minh lựa chọn này tối ưu cho phát hiện tấn công.')
])

page('4. Kiểm tra thời gian và IAT của v3',[
p('FLOW_START_MILLISECONDS và FLOW_END_MILLISECONDS được diễn giải theo Unix epoch mili giây để kiểm tra khoảng thời gian. Thống kê hiển thị theo UTC.'),
tab(['Kiểm tra','Số dòng / giá trị'],[
['Thời điểm kết thúc trước bắt đầu',n(diag['end_before_start'])],
['END - START khác FLOW_DURATION',n(diag['timestamp_duration_disagreement'])],
['Độ lệch thời lượng tuyệt đối > 1 ms',n(diag['timestamp_duration_gap_gt_1ms'])],
['Độ lệch tuyệt đối lớn nhất',pct(diag['timestamp_duration_max_abs_gap_ms'],0)+' ms'],
['IAT src->dst: MIN > MAX / AVG ngoài [MIN, MAX]',n(diag['iat_src_min_gt_max'])+' / '+n(diag['iat_src_avg_outside_minmax'])],
['IAT dst->src: MIN > MAX / AVG ngoài [MIN, MAX]',n(diag['iat_dst_min_gt_max'])+' / '+n(diag['iat_dst_avg_outside_minmax'])]],[343,152]),
p('Khoảng thời điểm bắt đầu: '+m['timestamp_range_utc']['FLOW_START_MILLISECONDS']['min']+' đến '+m['timestamp_range_utc']['FLOW_START_MILLISECONDS']['max']+'.'),
h('Quy tắc sử dụng'),
p('Loại hai thời điểm tuyệt đối khỏi baseline để hạn chế mô hình dựa vào lịch thu thập. Giữ nguyên FLOW_DURATION_MILLISECONDS và tám cột IAT. Không ghi đè thời lượng bằng END - START vì chưa có cấu hình bộ trích xuất để giải thích chênh lệch.'),
p('IAT mô tả khoảng cách thời gian giữa các gói. Tên cột thể hiện MIN, MAX, AVG, STDDEV theo hai hướng. Từ điển đi kèm không ghi đơn vị IAT rõ ràng, nên báo cáo dùng giá trị gốc và không tự quy đổi sang ms.'),
h('Các điểm trong từ điển cần ghi nhận'),
p('Đã bỏ khoảng trắng cuối tên của '+str(m['dictionary_whitespace_trimmed'])+' đặc trưng trong bản từ điển dùng để đối chiếu. File nguồn được giữ nguyên. Mô tả DURATION_IN/OUT trùng nhau; mô tả nhiều trường IAT chiều đích về nguồn lặp nội dung “Minimum”. Danh mục giữ mô tả gốc và ghi chú cách xử lý.'),
note('Có timestamp không đồng nghĩa phép đánh giá đã độc lập theo thời gian. Bộ chia hiện tại tiếp tục dùng nhóm liên quan như v2; các tập có thể phủ cùng khoảng ngày. Thống kê theo ngày ở daily_class_counts.csv chỉ phục vụ khảo sát dữ liệu.')
])

page('5. Đầu vào giống nhau nhưng khác nhãn',[
p('Bản ghi trùng hoàn toàn được kiểm tra trên cả đặc trưng lẫn nhãn. Các flow cùng vector đặc trưng nhưng khác Attack được giữ nguyên nhãn và đặt cùng nhóm khi chia tập.'),
tab(['Phạm vi','Nhóm khác nhãn Attack','Dòng liên quan'],[
[str(nf)+' đặc trưng gốc',n(m['all_feature_conflict_groups']),n(m['all_feature_conflict_rows'])],
[str(nc)+' ứng viên đầu vào',n(m['predictor_conflict_groups']),n(m['predictor_conflict_rows'])]],[220,145,130]),
p('Trên '+str(nc)+' đầu vào, có '+n(m['identical_predictor_extra_rows'])+' dòng dư nếu chỉ đếm sự lặp vector. Có '+n(m['predictor_binary_conflict_groups'])+' nhóm đồng thời chứa Benign và Attack, tương ứng '+n(m['predictor_binary_conflict_rows'])+' dòng.'),
tab(['Lớp','Dòng khác nhãn trên '+str(nf)+' đặc trưng','Dòng khác nhãn trên '+str(nc)+' đầu vào'],[
[c,n(amb.loc[(amb.scope=='all_53_features')&(amb.Attack==c),'ambiguous_rows'].iloc[0]),n(amb.loc[(amb.scope=='model_48_features')&(amb.Attack==c),'ambiguous_rows'].iloc[0])] for c in cls.Attack],[145,175,175]),
h('Ý nghĩa đối với bài toán phân loại'),
p('Nếu cùng một đầu vào đi kèm nhiều loại tấn công, một bộ phân loại chỉ quan sát vector đó không thể luôn chọn đúng mọi nhãn. Đây là giới hạn thông tin của đầu vào, chưa đủ để xác định nhãn nào sai.'),
p('Bỏ IP, mã giao dịch và thời điểm tuyệt đối có thể gộp các vector trước đây khác nhau. Vì vậy số nhóm và số dòng mâu thuẫn cần tính lại theo đúng tập đầu vào. Không dùng các bất đồng nhãn này để tự sửa nhãn hoặc xóa lớp hiếm.')
])

page('6. Đặc trưng và quy tắc tiền xử lý',[
p('Từ '+str(nf)+' đặc trưng gốc, loại năm trường khỏi danh sách ứng viên: hai IP, DNS_QUERY_ID và hai timestamp tuyệt đối. Còn '+str(nc)+' ứng viên; sau kiểm tra cột hằng trên train, dùng '+str(nm)+' đầu vào.'),
tab(['Nhóm','Đặc trưng / cách sử dụng'],[
['Metadata','IPV4_SRC_ADDR, IPV4_DST_ADDR, DNS_QUERY_ID, FLOW_START/END_MILLISECONDS: chỉ đối chiếu, chia nhóm hoặc khảo sát thời gian.'],
['Lưu lượng và tốc độ','IN/OUT_BYTES, IN/OUT_PKTS, SECOND_BYTES, AVG_THROUGHPUT: giữ giá trị gốc.'],
['Thời lượng và IAT','FLOW_DURATION_MILLISECONDS, DURATION_IN/OUT; tám cột IAT theo hai hướng.'],
['Giao thức, cổng, cờ','PROTOCOL, L7_PROTO, L4_SRC/DST_PORT, TCP_FLAGS, CLIENT/SERVER_TCP_FLAGS.'],
['TTL và kích thước','MIN/MAX_TTL, LONGEST/SHORTEST_FLOW_PKT, MIN/MAX_IP_PKT_LEN, NUM_PKTS_*.'],
['Truyền lại và cửa sổ','RETRANSMITTED_*; TCP_WIN_MAX_IN/OUT.'],
['Trường dịch vụ','ICMP_TYPE, ICMP_IPV4_TYPE, DNS_QUERY_TYPE, DNS_TTL_ANSWER, FTP_COMMAND_RET_CODE.']],[130,365]),
h('Áp dụng cho baseline mô hình cây'),
p('Không chuẩn hóa thang đo, không one-hot, không SMOTE. Giữ mã giao thức, cổng và dịch vụ như file gốc; chúng không có thứ tự tự nhiên chỉ vì được lưu dưới dạng số. Logarit chỉ dùng để vẽ, không thay đổi dữ liệu huấn luyện.'),
p('Median và danh sách cột hằng chỉ học trên train. Các cột bị loại vì hằng/thiếu toàn bộ: '+(', '.join(prep['train_constant_or_all_missing']) or 'không có')+'. Danh sách đầu vào chính thức và median nằm trong preprocessing.json.'),
p('Label, Attack, Attack_code, source_row_id, group_id và split không được đưa vào X. Hàm load_split chỉ đọc danh sách model_features. Dữ liệu nhãn dùng Label cho nhị phân, Attack_code cho đa lớp.'),
small('Danh mục đầy đủ 53 đặc trưng: feature_catalog.csv, gồm mô tả nguồn, nhóm chức năng và vai trò. Chưa lựa chọn đặc trưng theo điểm mô hình hoặc theo test.')
])

page('7. EDA lưu lượng trên tập train',[
fig(fig3,'03_train_distributions','Hình 2. Phân bố chuẩn hóa riêng cho '+n(train.benign)+' Benign và '+n(train.attack)+' Attack trên train.'),
p('EDA là phân tích khám phá dữ liệu. Biểu đồ so sánh hình dạng phân bố; trục Y là phần trăm trong từng lớp. Trục X dùng log10(1 + giá trị) để thể hiện cả giá trị nhỏ và lớn. Khoảng trục được lấy từ train và bao phủ toàn bộ giá trị hữu hạn không âm.'),
fig(fig6,'06_train_correlations','Hình 3. Độ dài thanh là |rho|; số cuối thanh là hệ số Spearman có dấu.'),
small('Spearman tính trên '+n(d['correlation_sample_n'])+' dòng lấy từ train sau điền median, seed '+str(m['seed'])+'. Có '+str(d['high_correlation_pairs_ge_0_90'])+' cặp đạt |rho| >= 0,90. Tương quan không phải quan hệ nhân quả hay độ quan trọng mô hình.')
])

page('8. EDA IAT và giá trị bằng 0',[
fig(fig4,'04_train_iat','Hình 4. IAT trung bình theo hai hướng, dùng giá trị gốc vì từ điển không ghi rõ đơn vị.'),
p('Tám đặc trưng IAT bổ sung thông tin về nhịp truyền gói. Giá trị bằng 0 có thể cần được giải thích theo số gói và cách trích xuất. Chưa thể kết luận cột IAT tốt hơn các đặc trưng v2 chỉ từ biểu đồ.'),
fig(fig5,'05_train_zero_values','Hình 5. Thống kê trên train và chỉ xét các cột trong model_features.'),
p('Tỷ lệ 0 cao không đồng nghĩa đặc trưng vô ích. Một trường dịch vụ có thể chỉ xuất hiện ở ít flow. Chưa loại cột chỉ vì nhiều số 0; chỉ loại cột hằng theo train.'),
p('Thí nghiệm sau có thể so sánh baseline có và không có IAT trên cùng cách chia. So sánh điểm mô hình v2 với v3 cần lưu ý các bản ghi và cách nhóm có thể thay đổi; không quy mọi chênh lệch cho tám cột mới.')
])

page('9. Chia tập và kiểm soát rò rỉ',[
p('<b>Bước 1.</b> Tạo khóa 5-tuple hai chiều từ hai cặp (IP, port) và PROTOCOL. Hai flow đảo chiều có cùng khóa. Có '+n(m['bidirectional_tuple_groups'])+' khóa; khóa lớn nhất có '+n(m['largest_tuple_rows'])+' dòng.'),
p('<b>Bước 2.</b> Nối các khóa có cùng vector '+str(nc)+' đầu vào. Các quan hệ nối tiếp được gộp thành thành phần liên thông. Có '+n(m['final_groups'])+' nhóm cuối; nhóm lớn nhất có '+n(m['largest_group_rows'])+' dòng.'),
p('<b>Bước 3.</b> Phân bổ nguyên nhóm vào ba tập với đích 60/20/20. Greedy ưu tiên nhóm có tỷ trọng lớn theo lớp; tại mỗi bước chọn tập làm giảm nhiều nhất sai lệch bình phương của tỷ lệ lớp và tổng số dòng. Seed phá hòa, không dùng điểm mô hình.'),
tab(['Tập','Số dòng','% tổng','Số nhóm','% Attack'],[[r.split,n(r.rows),pct(r.percent),n(r.groups),pct(r.attack/r.rows*100,3)] for _,r in summary.iterrows()],[80,110,75,120,110]),
h('Các kiểm soát đã thực hiện'),
p('Không có group_id, khóa 5-tuple hai chiều hoặc vector đầu vào mô hình giống hệt đi qua các tập. Kiểm tra được thực hiện lại sau khi xuất dữ liệu. Không cân bằng validation/test và không chọn ngưỡng bằng test.'),
p('Số IP dùng chung theo từng cặp: '+ '; '.join(k.replace('__',' / ')+': '+str(v) for k,v in m['shared_ips'].items())+'. Vì vậy chưa phải đánh giá trên host mới.'),
note('Đây là phép chia theo nhóm, không chia theo thời gian. 5-tuple có thể tái xuất hiện ở nhiều phiên và nhiều ngày; gộp chúng là lựa chọn bảo thủ để giữ nhất quán với v2. Các kiểm tra không chứng minh mọi phụ thuộc thống kê đã biến mất.')
])

gr=spl.loc[spl.Attack=='Generic'].iloc[0];wr=spl.loc[spl.Attack=='Worms'].iloc[0]
page('10. Phân bố lớp sau chia',[
tab(['Lớp','Train','Validation','Test'],[[r.Attack,n(r.train),n(r.validation),n(r.test)] for _,r in spl.iterrows()],[174,107,107,107]),
fig(fig2,'02_split_by_class','Hình 6. Mỗi thanh bằng 100% số flow của một lớp; đây không phải tỷ lệ lớp trong từng tập.'),
p('<b>Generic:</b> '+ ' / '.join(n(gr[x]) for x in ['train','validation','test'])+' dòng; tỷ lệ '+ ' / '.join(pct(gr[x]/gr.total*100) for x in ['train','validation','test'])+'%. Số nhóm chứa Generic tương ứng: '+' / '.join(n(m['groups_per_class_by_split'][x]['Generic']) for x in ['train','validation','test'])+'.'),
p('Giữ nguyên nhóm có thể làm lệch tỷ lệ từng lớp. Heuristic không bảo đảm tối ưu toàn cục. Số dòng không đồng nghĩa số nhóm độc lập; bảng nhóm lớn nằm trong largest_groups.csv.'),
p('<b>Worms:</b> '+ ' / '.join(n(wr[x]) for x in ['train','validation','test'])+' dòng. Một dự đoán đổi đúng/sai trên test làm Recall thay đổi khoảng '+pct(100/wr.test)+' điểm phần trăm. Cần thận trọng với chênh lệch nhỏ.')
])

page('11. Kiểm chứng và tái lập',[
tab(['Kiểm tra','Kết quả'],[
['Đọc lại toàn bộ ba tập',n(checks['rows_read'])+' dòng'],
['source_row_id không lặp, không giao nhau','PASS'],
['group_id và 5-tuple hai chiều không giao nhau','PASS'],
['Vector đầu vào cuối cùng không đi qua các tập','PASS'],
['Mọi đầu vào là số hữu hạn','PASS'],
['Nhãn nhị phân và mã đa lớp nhất quán','PASS'],
['Đủ các lớp trong ba tập, số đếm khớp','PASS'],
['CSV và từ điển nguồn giữ nguyên SHA-256','PASS']],[363,132]),
p('Python '+m['python']+'; pandas '+m['pandas']+'; NumPy '+m['numpy']+'. Seed '+str(m['seed'])+'. Giữ thứ tự nguồn trong mỗi tập. Tham số tiền xử lý chỉ tính trên train.'),
p('SHA-256 của CSV nguồn:<br/><font size="8">'+m['input_sha256'][:32]+'<br/>'+m['input_sha256'][32:]+'</font>'),
h('Chạy đủ ba bước'),
p('Bước 1: prepare_data.py kiểm tra, chia tập và xác minh. Bước 2: analyze_details.py tạo phân tích chi tiết. Bước 3: build_report.py tạo PDF, Markdown và sáu biểu đồ, mỗi biểu đồ có PNG và SVG. run_all.py thực hiện cả ba bước bằng một lệnh.'),
p('HUONG_DAN.md chứa cách chạy bằng VS Code và PowerShell. Lần chạy mới mặc định tạo thư mục riêng trong chay_lai. Có lựa chọn chỉ dựng lại báo cáo từ thống kê đã có.'),
small('work/ chứa cache tái dựng và ảnh kiểm tra bố cục. Không cần cache để sử dụng train/validation/test, không dùng cache làm đầu vào học. checksums.sha256 ghi mã kiểm tra các tệp bàn giao.')
])

page('12. Bàn giao và kế hoạch tuần 6-7',[
tab(['Sản phẩm','Vị trí'],[
['Báo cáo','Bao_cao_tuan_4_5_v3.pdf; Bao_cao_tuan_4_5_v3.md'],
['Dữ liệu mô hình','data/train.csv.gz; validation.csv.gz; test.csv.gz'],
['Metadata và nhóm','data/row_metadata.csv.gz; group_assignments.csv.gz'],
['Phân tích','analysis/: chất lượng, nhãn, đặc trưng, IAT/thời gian, tương quan, mâu thuẫn và kiểm chứng'],
['Sáu biểu đồ','figures/: bản PNG và SVG để đưa vào slide'],
['Mã tái lập','code/: xử lý, EDA, loader và tạo báo cáo'],
['Hướng dẫn thực hiện','HUONG_DAN.md; Project1_v3.code-workspace']],[145,350]),
h('Công việc tiếp theo'),
p('Huấn luyện Decision Tree, Random Forest và XGBoost trên train. Bài toán chính dùng Label; phân tích đa lớp dùng Attack_code. Dùng cùng cách chia và cùng danh sách đầu vào để so sánh mô hình.'),
p('Trên validation, ghi TP/FP/FN/TN, Precision, Recall, F1, FPR, số FP trên 10.000 Benign và thời gian chạy. Với đa lớp, thêm Macro-F1, Recall/F1 và support từng lớp. Accuracy là chỉ số phụ.'),
p('Chọn tham số và ngưỡng trên validation; giữ test cho đánh giá cuối. Mục tiêu Recall tối thiểu 95% là tiêu chí thiết kế của project, chưa phải kết quả đạt được. Có thể khảo sát thêm IAT, cổng, TTL và ICMP bằng các thí nghiệm bỏ/giữ đặc trưng.'),
h('Nguồn và giới hạn'),
p('[1] CSV và từ điển v3 do sinh viên cung cấp; dấu vết file trong manifest.json.<br/>[2] Bản ghi dữ liệu của University of Queensland: NF-UNSW-NB15-v3, 2025. DOI: 10.48610/6e0eda1.<br/>[3] Kế hoạch Project 1, nhiệm vụ tuần 4-5 và quy trình v2 đã thực hiện.<br/>[4] Các bảng thống kê được sinh từ lần xử lý v3 này.'),
small('Thông tin phiên bản và đặc trưng thời gian: https://researchdata.edu.au/nf-unsw-nb15-v3/3485172. Các số liệu thực nghiệm trong báo cáo lấy từ file địa phương. Chưa đánh giá cải thiện FPR, zero-day hoặc khả năng triển khai ngoài dữ liệu nghiên cứu.')
])

story=[];md=[]
def strip(s):return html.unescape(re.sub("<[^>]+>","",s.replace("<br/>","\n")))
for idx,(title,blocks) in enumerate(pages):
    if idx:story.append(PageBreak())
    story.append(Paragraph(title,styles["title"]));md.extend(["# "+title,""])
    for block in blocks:
        typ=block[0]
        if typ in styles:
            story.append(Paragraph(block[1],styles[typ]))
            md.extend([("## " if typ=="h" else "")+strip(block[1]),""])
        elif typ=="table":
            _,heads,rows,widths=block
            cells=[[Paragraph(html.escape(str(v)),styles["head"]) for v in heads]]
            cells += [[Paragraph(html.escape(str(v)),styles["cell"]) for v in row] for row in rows]
            t=Table(cells,colWidths=widths,repeatRows=1,hAlign="LEFT")
            t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),NAVY),("VALIGN",(0,0),(-1,-1),"TOP"),
                ("LEFTPADDING",(0,0),(-1,-1),7),("RIGHTPADDING",(0,0),(-1,-1),7),
                ("TOPPADDING",(0,0),(-1,-1),5),("BOTTOMPADDING",(0,0),(-1,-1),5),
                ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white,PALE]),
                ("LINEBELOW",(0,-1),(-1,-1),.5,GRID)]))
            story.extend([t,Spacer(1,8)])
            md.extend(["| "+" | ".join(heads)+" |","| "+" | ".join(["---"]*len(heads))+" |"])
            md.extend(["| "+" | ".join(str(v).replace("|","/") for v in row)+" |" for row in rows]);md.append("")
        elif typ=="fig":
            _,dr,name,caption=block;story.extend([dr,Paragraph(caption,styles["small"])])
            md.extend(["!["+caption+"](figures/"+name+".png)",""])
def footer(c,doc):
    c.setStrokeColor(GRID);c.line(50,43,545,43)
    c.setFont("Arial",8);c.setFillColor(GRAY)
    c.drawString(50,29,"Hoàng Tùng Lâm · Project 1 · Tuần 4-5 · "+date_text+"")
    c.drawRightString(545,29,str(doc.page))
    if doc.page>1:
        c.setFont("Arial",7.5);c.drawString(50,810,"NETWORK FLOW / KIỂM TRA DỮ LIỆU & CHIA TẬP")
pdf=O/"Bao_cao_tuan_4_5_v3.pdf"
SimpleDocTemplate(str(pdf),pagesize=A4,rightMargin=50,leftMargin=50,topMargin=53,bottomMargin=56,
    title="Project 1 - Bao cao tuan 4-5 - NF-UNSW-NB15-v3",author="Hoang Tung Lam").build(story,onFirstPage=footer,onLaterPages=footer)
(O/"Bao_cao_tuan_4_5_v3.md").write_text("\n".join(md),encoding="utf-8")
print("Created",pdf,flush=True)
doc=pypdfium2.PdfDocument(str(pdf))
print("Pages:",len(doc),flush=True)
for i in range(len(doc)):
    pageobj=doc[i]
    pageobj.render(scale=1.4).to_pil().save(O/f"work/render/page-{i+1:02d}.png")
doc.close()

