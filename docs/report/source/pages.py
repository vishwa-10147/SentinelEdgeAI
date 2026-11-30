import json, re, subprocess, sys
pdf = 'SentinelEdgeAI_Project_Stage1_Report.pdf'
n = int(re.search(r'Pages:\s+(\d+)', subprocess.run(['pdfinfo', pdf], capture_output=True, text=True).stdout).group(1))
pages = []
for i in range(1, n + 1):
    t = subprocess.run(['pdftotext', '-f', str(i), '-l', str(i), '-layout', pdf, '-'], capture_output=True, text=True).stdout
    lines = [l.strip() for l in t.splitlines() if l.strip()]
    pages.append((lines[-1] if lines else '', re.sub(r'\s+', ' ', t), lines))
body = next(i for i, (num, _, lines) in enumerate(pages) if num == '1' and any(l == 'CHAPTER 1' for l in lines))
m = json.load(open('markers.json'))
out, missing = {}, []
def find(start, pred):
    for i in range(start, n):
        if pred(pages[i]): return pages[i][0]
front = {'cert': 'CERTIFICATE', 'decl': 'DECLARATION', 'ack': 'ACKNOWLEDGEMENT', 'abs': 'ABSTRACT', 'toc': 'TABLE OF CONTENTS', 'lof': 'LIST OF FIGURES', 'lot': 'LIST OF TABLES', 'loa': 'LIST OF ABBREVIATIONS'}
for k, title in front.items():
    out[k] = find(1, lambda p: title in p[2][:3] or (k == 'cert' and 'CERTIFICATE' in p[2]))
for e in m['toc']:
    k = e['key']
    if k in front: continue
    if k.startswith('ch'):
        no = k[2:]; out[k] = find(body, lambda p: f'CHAPTER {no}' in p[2])
    elif k in ('bib',): out[k] = find(body, lambda p: 'BIBLIOGRAPHY' in p[2][:2])
    elif k == 'appA': out[k] = find(body, lambda p: 'APPENDIX A: SOURCE CODE' in p[2][:2])
    else:
        out[k] = find(body, lambda p: ' ' + e['title'] + ' ' in ' ' + p[1] + ' ')
for e in m['lof']: out[e['key']] = find(body, lambda p: e['no'] + ':' in p[1])
for e in m['lot']: out[e['key']] = find(body, lambda p: e['no'] + ':' in p[1])
missing = [k for k, v in out.items() if not v]
json.dump(out, open('pages.json', 'w'), indent=1)
print('body pdf page', body + 1, 'missing', missing); print(out)
