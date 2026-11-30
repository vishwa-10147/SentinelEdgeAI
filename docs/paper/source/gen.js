// Generates the IEEE paper as LaTeX (IEEEtran) and as a two-column .docx from content.js
const fs = require('fs');
const path = require('path');
const C = require('./content');
const D = require('docx');
const { Document, Packer, Paragraph, TextRun, ImageRun, Table, TableRow, TableCell, WidthType, AlignmentType,
  BorderStyle, TabStopType, SectionType, LevelFormat } = D;

const OUT = __dirname;
const ROMAN = ['I', 'II', 'III', 'IV', 'V', 'VI', 'VII', 'VIII', 'IX', 'X'];

// ---------- citation numbering (first appearance) ----------
const order = [];
const allText = JSON.stringify(C.body);
for (const m of allText.matchAll(/\[@([^\]]+)\]/g)) for (const k of m[1].split(',').map(s => s.trim())) {
  if (!C.refs[k]) throw new Error('missing ref ' + k);
  if (!order.includes(k)) order.push(k);
}
const unused = Object.keys(C.refs).filter(k => !order.includes(k));
if (unused.length) console.warn('unused refs:', unused);
const num = (k) => order.indexOf(k) + 1;
function citeNums(keys) {
  const n = keys.map(num).sort((a, b) => a - b);
  // compress ranges: [1]–[3]
  const parts = []; let i = 0;
  while (i < n.length) { let j = i; while (j + 1 < n.length && n[j + 1] === n[j] + 1) j++;
    parts.push(j - i >= 2 ? `[${n[i]}]–[${n[j]}]` : n.slice(i, j + 1).map(x => `[${x}]`).join(', ')); i = j + 1; }
  return parts.join(', ');
}

// ---------- LaTeX ----------
const U2TEX = [
  ['≥', '$\\geq$'], ['≤', '$\\leq$'], ['×', '$\\times$'], ['±', '$\\pm$'], ['∈', '$\\in$'], ['…', '\\ldots{}'], ['ρ', '$\\rho$'], ['τ', '$\\tau$'],
  ['σ', '$\\sigma$'], ['μ', '$\\mu$'], ['Δ', '$\\Delta$'], ['ℓ', '$\\ell$'], ['x̄', '$\\bar{x}$'], ['−', '$-$'], ['→', '$\\rightarrow$'], ['†', '\\textsuperscript{\\dag}'], ['‡', '\\textsuperscript{\\ddag}'],
];
function texEsc(s) {
  return s.replace(/\\/g, '\\textbackslash{}').replace(/([&%$#_{}])/g, '\\$1').replace(/~/g, '\\textasciitilde{}').replace(/\^/g, '\\textasciicircum{}');
}
function tex(text) {
  // tokenise markup first, then escape plain parts
  const re = /(\*\*[^*]+\*\*|\*[^*]+\*|~[^~]+~|\[@[^\]]+\])/g;
  let out = '', last = 0, m;
  const plain = (s) => { let t = texEsc(s); for (const [u, l] of U2TEX) t = t.split(u).join(l); return t.replace(/"([^"]*)"/g, "``$1''"); };
  while ((m = re.exec(text))) {
    out += plain(text.slice(last, m.index));
    const t = m[0];
    if (t.startsWith('**')) out += `\\textbf{${tex(t.slice(2, -2))}}`;
    else if (t.startsWith('[@')) out += `~\\cite{${t.slice(2, -1).split(',').map(s => s.trim()).join(',')}}`;
    else if (t.startsWith('~')) out += `\\textsubscript{${plain(t.slice(1, -1))}}`;
    else out += `\\emph{${tex(t.slice(1, -1))}}`;
    last = m.index + t.length;
  }
  out += plain(text.slice(last));
  return out.replace(/ ~\\cite/g, '~\\cite');
}
function buildTex() {
  const L = [];
  L.push('\\documentclass[conference]{IEEEtran}', '\\IEEEoverridecommandlockouts',
    '\\usepackage[utf8]{inputenc}', '\\usepackage[T1]{fontenc}', '\\usepackage{cite}', '\\usepackage{amsmath,amssymb,amsfonts}',
    '\\usepackage{graphicx}', '\\usepackage{textcomp}', '\\usepackage{array}', '\\usepackage{url}', '',
    '\\begin{document}', '', `\\title{${tex(C.title)}}`, '', '\\author{');
  C.authors.forEach((a, i) => {
    L.push(`\\IEEEauthorblockN{${tex(a.name)}}`, `\\IEEEauthorblockA{${a.lines.map(tex).join(' \\\\\n')} \\\\\n% e-mail address}`);
    if (i < C.authors.length - 1) L.push('\\and');
  });
  L.push('}', '', '\\maketitle', '', `\\begin{abstract}\n${tex(C.abstract)}\n\\end{abstract}`, '',
    `\\begin{IEEEkeywords}\n${tex(C.keywords)}\n\\end{IEEEkeywords}`, '');
  for (const b of C.body) {
    if (b.h1) L.push(`\\section{${tex(b.h1)}}`);
    else if (b.h2) L.push(`\\subsection{${tex(b.h2)}}`);
    else if (b.p) L.push(tex(b.p), '');
    else if (b.bullets) { L.push('\\begin{itemize}'); b.bullets.forEach(x => L.push(`\\item ${tex(x)}`)); L.push('\\end{itemize}', ''); }
    else if (b.eq) L.push(`\\begin{equation}\n${Array.isArray(b.eq) ? '\\begin{aligned}\n&' + b.eq.join('\\\\\n&\\quad ') + '\n\\end{aligned}' : b.eq}\n\\label{eq:${b.label}}\n\\end{equation}`);
    else if (b.fig) L.push('\\begin{figure}[t]', '\\centering', `\\includegraphics[width=\\columnwidth]{${b.fig}}`,
      `\\caption{${tex(b.caption)}}`, `\\label{fig:${b.label}}`, '\\end{figure}', '');
    else if (b.table) {
      const spec = b.widths.map(w => `p{${(w * 0.93).toFixed(2)}\\columnwidth}`).join('|');
      L.push('\\begin{table}[t]', `\\caption{${tex(b.table)}}`, `\\label{tab:${b.label}}`, '\\centering', '\\footnotesize',
        '\\setlength{\\tabcolsep}{3pt}', `\\begin{tabular}{|${spec}|}`, '\\hline',
        b.cols.map(c => `\\textbf{${tex(c)}}`).join(' & ') + ' \\\\ \\hline');
      b.rows.forEach(r => L.push(r.map(tex).join(' & ') + ' \\\\ \\hline'));
      L.push('\\end{tabular}');
      if (b.note) L.push(`\\\\[2pt]\\parbox{\\columnwidth}{\\scriptsize ${tex(b.note)}}`);
      L.push('\\end{table}', '');
    }
  }
  L.push('\\begin{thebibliography}{00}');
  order.forEach(k => L.push(`\\bibitem{${k}} ${tex(C.refs[k])}`));
  L.push('\\end{thebibliography}', '', '\\end{document}', '');
  return L.join('\n');
}

// ---------- DOCX (IEEE two-column look) ----------
const FONT = 'Times New Roman';
const COL_W = 5040;                        // 3.5 in column (Letter, 0.625 in side margins, 0.25 in gutter)
function runs(text, size = 20, base = {}) {
  const re = /(\*\*[^*]+\*\*|\*[^*]+\*|~[^~]+~|\[@[^\]]+\])/g;
  const out = []; let last = 0, m;
  const push = (t, o = {}) => t && out.push(new TextRun({ text: t, font: FONT, size, ...base, ...o }));
  while ((m = re.exec(text))) {
    push(text.slice(last, m.index));
    const t = m[0];
    if (t.startsWith('**')) runs(t.slice(2, -2), size, { ...base, bold: true }).forEach(r => out.push(r));
    else if (t.startsWith('[@')) push(citeNums(t.slice(2, -1).split(',').map(s => s.trim())));
    else if (t.startsWith('~')) push(t.slice(1, -1), { subScript: true });
    else runs(t.slice(1, -1), size, { ...base, italics: !base.italics }).forEach(r => out.push(r));
    last = m.index + t.length;
  }
  push(text.slice(last));
  return out;
}
function pngSize(f) { const b = fs.readFileSync(f); return { w: b.readUInt32BE(16), h: b.readUInt32BE(20) }; }
const nb = { style: BorderStyle.NONE, size: 0, color: 'FFFFFF' };
const line = { style: BorderStyle.SINGLE, size: 4, color: '000000' };

function buildDocx() {
  let h1 = 0, h2 = 0, fig = 0, tab = 0, eqn = 0;
  const body = [];
  const para = (children, o = {}) => new Paragraph({ children, alignment: o.align ?? AlignmentType.JUSTIFIED,
    spacing: { after: o.after ?? 0, before: o.before ?? 0, line: 228 }, indent: o.indent ?? { firstLine: 202 }, keepNext: o.keepNext });
  for (const b of C.body) {
    if (b.h1) { h1++; h2 = 0;
      body.push(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 160, after: 80 }, keepNext: true,
        children: [new TextRun({ text: `${ROMAN[h1 - 1]}. ${b.h1}`, font: FONT, size: 20, smallCaps: true })] })); }
    else if (b.h2) { h2++;
      body.push(new Paragraph({ spacing: { before: 100, after: 60 }, keepNext: true,
        children: [new TextRun({ text: `${String.fromCharCode(64 + h2)}. ${b.h2}`, font: FONT, size: 20, italics: true })] })); }
    else if (b.p) body.push(para(runs(b.p)));
    else if (b.bullets) b.bullets.forEach(x => body.push(new Paragraph({ children: runs(x), numbering: { reference: 'bul', level: 0 },
      alignment: AlignmentType.JUSTIFIED, spacing: { after: 20, line: 228 } })));
    else if (b.eq) { eqn++;
      const f = path.join(OUT, 'eq', `eq${eqn}.png`);
      let img = new TextRun('[eq]');
      if (fs.existsSync(f)) { const { w, h } = pngSize(f); img = new ImageRun({ type: 'png', data: fs.readFileSync(f),
        transformation: { width: Math.round(w / 300 * 96), height: Math.round(h / 300 * 96) }, altText: { title: `Equation ${eqn}`, description: b.eq, name: `eq${eqn}` } }); }
      body.push(new Paragraph({ spacing: { before: 60, after: 60 }, indent: { firstLine: 0 },
        tabStops: [{ type: TabStopType.CENTER, position: COL_W / 2 }, { type: TabStopType.RIGHT, position: COL_W }],
        children: [new TextRun({ text: '\t', font: FONT, size: 20 }), img, new TextRun({ text: `\t(${eqn})`, font: FONT, size: 20 })] })); }
    else if (b.fig) { fig++;
      const f = path.join(OUT, 'fig', b.fig); const { w, h } = pngSize(f); const wi = 3.4, hi = wi * h / w;
      body.push(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 100, after: 40 }, keepNext: true,
        children: [new ImageRun({ type: 'png', data: fs.readFileSync(f), transformation: { width: Math.round(wi * 96), height: Math.round(hi * 96) },
          altText: { title: `Fig. ${fig}`, description: b.caption, name: `fig${fig}` } })] }));
      body.push(new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { after: 120 }, children: [
        new TextRun({ text: `Fig. ${fig}.  `, font: FONT, size: 16 }), ...runs(b.caption, 16)] })); }
    else if (b.table) { tab++;
      body.push(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 100, after: 0 }, keepNext: true,
        children: [new TextRun({ text: `TABLE ${ROMAN[tab - 1]}`, font: FONT, size: 16 })] }));
      body.push(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 60 }, keepNext: true,
        children: [new TextRun({ text: b.table.toUpperCase(), font: FONT, size: 16, smallCaps: true })] }));
      const widths = b.widths.map(w => Math.round(w * COL_W)); widths[widths.length - 1] = COL_W - widths.slice(0, -1).reduce((a, c) => a + c, 0);
      const cell = (t, w, head) => new TableCell({ width: { size: w, type: WidthType.DXA }, borders: { top: line, bottom: line, left: line, right: line },
        margins: { top: 20, bottom: 20, left: 50, right: 50 },
        children: [new Paragraph({ alignment: head ? AlignmentType.CENTER : AlignmentType.LEFT, spacing: { after: 0, line: 200 }, children: runs(t, 15, head ? { bold: true } : {}) })] });
      body.push(new Table({ width: { size: COL_W, type: WidthType.DXA }, columnWidths: widths, rows: [
        new TableRow({ tableHeader: true, cantSplit: true, children: b.cols.map((c, i) => cell(c, widths[i], true)) }),
        ...b.rows.map(r => new TableRow({ cantSplit: true, children: r.map((c, i) => cell(c, widths[i], false)) }))] }));
      body.push(new Paragraph({ spacing: { after: 100 }, indent: { firstLine: 0 }, alignment: AlignmentType.JUSTIFIED,
        children: b.note ? runs(b.note, 14) : [] })); }
  }
  // references
  body.push(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 160, after: 80 },
    children: [new TextRun({ text: 'References', font: FONT, size: 20, smallCaps: true })] }));
  order.forEach((k, i) => body.push(new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { after: 30, line: 200 },
    indent: { left: 360, hanging: 360 }, tabStops: [{ type: TabStopType.LEFT, position: 360 }],
    children: [new TextRun({ text: `[${i + 1}]\t`, font: FONT, size: 16 }), ...runs(C.refs[k], 16)] })));

  const head = [
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 200, line: 276 }, children: [new TextRun({ text: C.title, font: FONT, size: 48 })] }),
  ];
  // authors side by side in a borderless table
  const aw = Math.round(10440 / C.authors.length);
  head.push(new Table({ width: { size: 10440, type: WidthType.DXA }, columnWidths: C.authors.map(() => aw),
    borders: { top: nb, bottom: nb, left: nb, right: nb, insideHorizontal: nb, insideVertical: nb },
    rows: [new TableRow({ children: C.authors.map(a => new TableCell({ width: { size: aw, type: WidthType.DXA }, borders: { top: nb, bottom: nb, left: nb, right: nb },
      children: [new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 0 }, children: [new TextRun({ text: a.name, font: FONT, size: 22 })] }),
        ...a.lines.map(l => new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 0 }, children: [new TextRun({ text: l, font: FONT, size: 20, italics: l.startsWith('Dept') })] }))] })) })] }));
  head.push(new Paragraph({ spacing: { after: 200 }, children: [] }));

  const abs = [
    new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { after: 80, line: 216 }, indent: { firstLine: 202 }, children: [
      new TextRun({ text: 'Abstract', font: FONT, size: 18, bold: true, italics: true }), new TextRun({ text: '—', font: FONT, size: 18, bold: true }),
      ...runs(C.abstract, 18, { bold: true })] }),
    new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { after: 120, line: 216 }, indent: { firstLine: 202 }, children: [
      new TextRun({ text: 'Index Terms', font: FONT, size: 18, bold: true, italics: true }), new TextRun({ text: '—', font: FONT, size: 18, bold: true }),
      new TextRun({ text: C.keywords, font: FONT, size: 18, bold: true })] }),
  ];
  const page = { size: { width: 12240, height: 15840 }, margin: { top: 1080, bottom: 1440, left: 900, right: 900 } };
  return new Document({
    creator: C.authors.map(a => a.name).join(', '), title: C.title,
    styles: { default: { document: { run: { font: FONT, size: 20 } } } },
    numbering: { config: [{ reference: 'bul', levels: [{ level: 0, format: LevelFormat.BULLET, text: '•', alignment: AlignmentType.LEFT,
      style: { paragraph: { indent: { left: 360, hanging: 200 } } } }] }] },
    sections: [
      { properties: { page }, children: head },
      { properties: { type: SectionType.CONTINUOUS, page, column: { count: 2, space: 360, equalWidth: true } }, children: [...abs, ...body] },
    ],
  });
}

// equations list for rendering
fs.writeFileSync(path.join(OUT, 'eqs.json'), JSON.stringify(C.body.filter(b => b.eq).map(b => b.eq)));
fs.writeFileSync(path.join(OUT, 'SentinelEdgeAI_IEEE.tex'), buildTex());
Packer.toBuffer(buildDocx()).then(b => { fs.writeFileSync(path.join(OUT, 'SentinelEdgeAI_IEEE.docx'), b); console.log('refs', order.length, 'ok'); });
