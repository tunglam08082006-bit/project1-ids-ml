import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from datetime import datetime
from zoneinfo import ZoneInfo

CODE=Path(__file__).resolve().parent
SOURCE=Path(r'D:\project 1\f7546561558c07c5_NFV3DATA-A11964_A11964\f7546561558c07c5_NFV3DATA-A11964_A11964\data')

def finish(out):
    (out/'code').mkdir(exist_ok=True)
    for f in CODE.iterdir():
        if f.suffix in ('.py','.txt') and f.resolve()!=(out/'code'/f.name).resolve():
            shutil.copy2(f,out/'code'/f.name)
    digest=[]
    for f in sorted(out.rglob('*')):
        rel=f.relative_to(out)
        if not f.is_file() or any(x in rel.parts for x in ('work','__pycache__','chay_lai','.venv')) or f.name=='checksums.sha256' or f.name.startswith('nhat_ky'):
            continue
        h=hashlib.sha256()
        with f.open('rb') as stream:
            for b in iter(lambda:stream.read(8*1024*1024),b''): h.update(b)
        digest.append(h.hexdigest()+'  '+rel.as_posix())
    (out/'checksums.sha256').write_text('\n'.join(digest)+'\n',encoding='utf-8')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input',default=str(SOURCE/'NF-UNSW-NB15-v3.csv'))
    p.add_argument('--dictionary',default=str(SOURCE/'NetFlow_v3_Features.csv'))
    p.add_argument('--output',help='New output folder. Omit to create a dated folder under chay_lai.')
    p.add_argument('--report-only',action='store_true',help='Rebuild PDF and figures from existing analysis; requires --output.')
    a=p.parse_args()
    if a.report_only and not a.output: p.error('--report-only requires --output')
    out=Path(a.output) if a.output else CODE.parent/'chay_lai'/datetime.now(ZoneInfo('Asia/Bangkok')).strftime('lan_%Y%m%d_%H%M%S_%f')
    if not a.report_only and (out/'analysis/manifest.json').exists():
        p.error('Output already contains processed results. Choose a new folder, or use --report-only.')
    out.mkdir(parents=True,exist_ok=True)
    env=os.environ.copy();env['PYTHONUTF8']='1';env['PYTHONUNBUFFERED']='1'
    with (out/'nhat_ky_chay.txt').open('a',encoding='utf-8') as log:
        def say(t): print(t,flush=True);log.write(t+'\n');log.flush()
        def run(title,args):
            say('\n'+title)
            child=subprocess.Popen([sys.executable,'-X','utf8','-u',*args],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf-8',env=env)
            for line in child.stdout: say(line.rstrip())
            if child.wait(): raise RuntimeError('Buoc chay that bai: '+title)
        say('Thu muc ket qua: '+str(out))
        if not a.report_only:
            run('Buoc 1/3: kiem tra, tien xu ly, chia tap va kiem chung',[str(CODE/'prepare_data.py'),'--input',a.input,'--dictionary',a.dictionary,'--output',str(out),'--stage','all'])
            run('Buoc 2/3: phan tich nhan, dac trung va thoi gian',[str(CODE/'analyze_details.py'),'--output',str(out)])
        run('Buoc 3/3: tao bao cao PDF, Markdown va bieu do',[str(CODE/'build_report.py'),'--output',str(out)])
        for name in ('HUONG_DAN.md','Project1_v3.code-workspace'):
            original=CODE.parent/name
            if original.exists() and original.resolve()!=(out/name).resolve():
                content=original.read_text(encoding='utf-8')
                if name.endswith('.code-workspace'):
                    def relocate(value):
                        if isinstance(value,str): return value.replace(str(CODE.parent),str(out))
                        if isinstance(value,list): return [relocate(x) for x in value]
                        if isinstance(value,dict): return {k:relocate(v) for k,v in value.items()}
                        return value
                    content=json.dumps(relocate(json.loads(content)),ensure_ascii=False,indent=2)
                else: content=content.replace(str(CODE.parent),str(out))
                (out/name).write_text(content,encoding='utf-8')
        finish(out)
        say('HOAN TAT. Bao cao: '+str(out/'Bao_cao_tuan_4_5_v3.pdf'))

if __name__=='__main__': main()
