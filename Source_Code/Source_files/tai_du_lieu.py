import argparse
import sys
import urllib.request
from pathlib import Path

REPO = 'tunglam08082006-bit/project1-ids-ml'
TAG = 'du-lieu-v1'
FILES = ['NF-UNSW-NB15-v3.csv.gz', 'train.csv.gz', 'validation.csv.gz', 'test.csv.gz']


def download(url, dest):
    tmp = dest.with_name(dest.name + '.part')
    with urllib.request.urlopen(url) as r, open(tmp, 'wb') as f:
        total = int(r.headers.get('Content-Length') or 0)
        done = 0
        while chunk := r.read(1 << 20):
            f.write(chunk)
            done += len(chunk)
            if total:
                print(f'\r  {done / 2**20:,.0f} / {total / 2**20:,.0f} MB', end='', flush=True)
    print()
    tmp.replace(dest)


def main():
    ap = argparse.ArgumentParser(description='Tải dữ liệu NF-UNSW-NB15-v3 đã chia sẵn cho các notebook')
    ap.add_argument('--out', default=str(Path(__file__).resolve().parent / 'du_lieu'))
    ap.add_argument('--base-url', default=f'https://github.com/{REPO}/releases/download/{TAG}')
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for name in FILES:
        dest = out / name
        if dest.is_file() and dest.stat().st_size > 0:
            print(f'Đã có {dest}')
            continue
        print(f'Tải {name}')
        try:
            download(f'{args.base_url}/{name}', dest)
        except Exception as e:
            sys.exit(f'Lỗi khi tải {name}: {e}')
    print(f'Xong. Dữ liệu ở {out}')


if __name__ == '__main__':
    main()
