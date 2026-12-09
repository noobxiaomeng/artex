#!/usr/bin/env python3
"""
extract_route_map.py <JSDIR> <OUTDIR>

Scan downloaded JS chunks for routeMap / routeLink style objects:
  KEY:{name:"...",link:"/path"}

Writes route_map.json — used by build_perm_tree.py to resolve alias refs.
"""
import re, json, os, sys, glob

def main():
    if len(sys.argv) < 3:
        print("usage: extract_route_map.py <JSDIR> <OUTDIR>")
        sys.exit(1)
    jsdir, outdir = sys.argv[1], sys.argv[2]
    os.makedirs(outdir, exist_ok=True)

    best = {}
    files = []
    pat = re.compile(r'([A-Z_][A-Z0-9_]*):\{name:"([^"]*)",link:"([^"]+)"')

    for fp in glob.glob(os.path.join(jsdir, '*.js')):
        try:
            txt = open(fp, encoding='utf-8', errors='ignore').read()
        except Exception:
            continue
        hits = pat.findall(txt)
        if not hits:
            continue
        files.append(fp)
        # 合并而不是整体替换：routeMap 常分散在多个 chunk 里，按「命中最多」整体替换会把
        # 其余 chunk 的 route 全丢掉。同名 key 以先出现者为准（setdefault）。
        for k, n, l in hits:
            best.setdefault(k, {'name': n, 'link': l})

    if not best:
        print('[!] no routeMap pattern found — widen regex or grep manually')
        sys.exit(1)

    out = os.path.join(outdir, 'route_map.json')
    json.dump(best, open(out, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
    from_files = ', '.join(os.path.basename(f) for f in files) or '(none)'
    print(f'[+] {len(best)} routes from {len(files)} file(s) [{from_files}] -> {out}')

if __name__ == '__main__':
    main()
