// Builds the SentinelEdgeAI Project Stage-1 report (.docx).
// Usage: node build.js [pages.json]   (pages.json maps entry keys -> printed page numbers)
const fs = require('fs');
const path = require('path');
const D = require('docx');
const {
  Document, Packer, Paragraph, TextRun, ImageRun, Table, TableRow, TableCell, WidthType, AlignmentType,
  HeadingLevel, PageBreak, Footer, PageNumber, NumberFormat, BorderStyle, ShadingType, TabStopType,
  LevelFormat, VerticalAlign, SectionType,
  Math: M, MathRun: MR, MathFraction: MF, MathSubScript: MSub, MathSuperScript: MSup, MathSum: MSum,
  MathRadical: MRad, MathSubSuperScript: MSubSup, MathRoundBrackets: MRB,
} = D;

const PAGES = process.argv[2] && fs.existsSync(process.argv[2]) ? JSON.parse(fs.readFileSync(process.argv[2])) : {};
const pg = (k) => PAGES[k] || '00';
const FIG = path.join(__dirname, 'fig');
const FONT = 'Times New Roman';
const TEXT_W = 8640; // 6.0 in usable width in DXA (A4, 1.25in left / 1in right)

// ---------- registries for TOC / LOF / LOT ----------
const toc = [];   // {key, title, level}
const lof = [];   // {key, no, desc}
const lot = [];   // {key, no, desc}

// ---------- inline markup: **bold**, *italic* ----------
function runs(text, opts = {}) {
  const out = [];
  const re = /(\*\*[^*]+\*\*|\*[^*]+\*|~[^~]+~)/g;
  let last = 0, m;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(new TextRun({ text: text.slice(last, m.index), font: FONT, size: opts.size || 24, ...opts.run }));
    const t = m[0];
    if (t.startsWith('~')) out.push(new TextRun({ text: t.slice(1, -1), subScript: true, font: FONT, size: opts.size || 24, ...opts.run }));
    else if (t.startsWith('**')) out.push(new TextRun({ text: t.slice(2, -2), bold: true, font: FONT, size: opts.size || 24, ...opts.run }));
    else out.push(new TextRun({ text: t.slice(1, -1), italics: true, font: FONT, size: opts.size || 24, ...opts.run }));
    last = m.index + t.length;
  }
  if (last < text.length) out.push(new TextRun({ text: text.slice(last), font: FONT, size: opts.size || 24, ...opts.run }));
  return out;
}
const P = (text, o = {}) => new Paragraph({
  children: runs(text, o), alignment: o.align || AlignmentType.JUSTIFIED,
  spacing: { line: 360, after: o.after ?? 160, before: o.before ?? 0 }, indent: o.indent,
  keepNext: o.keepNext, pageBreakBefore: o.pageBreakBefore,
});
const PA = (text) => new Paragraph({ children: runs(text, { size: 23 }), alignment: AlignmentType.JUSTIFIED, spacing: { line: 312, after: 120 } });
const B = (text, level = 0) => new Paragraph({
  children: runs(text), numbering: { reference: 'bul', level }, alignment: AlignmentType.JUSTIFIED,
  spacing: { line: 360, after: 80 },
});
const N = (text, ref = 'num') => new Paragraph({
  children: runs(text), numbering: { reference: ref, level: 0 }, alignment: AlignmentType.JUSTIFIED,
  spacing: { line: 360, after: 80 },
});
const brk = () => new Paragraph({ children: [new PageBreak()] });
const center = (text, size = 24, bold = false, after = 120, extra = {}) => new Paragraph({
  alignment: AlignmentType.CENTER, spacing: { after, line: 300 },
  children: [new TextRun({ text, size, bold, font: FONT, ...extra })],
});

// chapter title (centered, new page) + TOC entry
function chapter(no, title) {
  const key = `ch${no}`;
  toc.push({ key, title: `CHAPTER ${no}: ${title}`, level: 0 });
  return [
    new Paragraph({ heading: HeadingLevel.HEADING_1, alignment: AlignmentType.CENTER, pageBreakBefore: true,
      spacing: { after: 60 }, children: [new TextRun({ text: `CHAPTER ${no}`, font: FONT, size: 28, bold: true })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 360 },
      children: [new TextRun({ text: title, font: FONT, size: 32, bold: true })] }),
  ];
}
// unnumbered front/back heading (centered, new page)
function frontHead(title, key, inToc = true, level = 0) {
  if (inToc) toc.push({ key, title, level });
  return new Paragraph({ heading: HeadingLevel.HEADING_1, alignment: AlignmentType.CENTER, pageBreakBefore: true,
    spacing: { after: 300 }, children: [new TextRun({ text: title, font: FONT, size: 32, bold: true })] });
}
function H2(no, title) {
  toc.push({ key: `s${no}`, title: `${no} ${title}`, level: 1 });
  return new Paragraph({ heading: HeadingLevel.HEADING_2, spacing: { before: 240, after: 160 }, keepNext: true,
    children: [new TextRun({ text: `${no} ${title}`, font: FONT, size: 28, bold: true })] });
}
function H3(no, title) {
  toc.push({ key: `s${no}`, title: `${no} ${title}`, level: 2 });
  return new Paragraph({ heading: HeadingLevel.HEADING_3, spacing: { before: 200, after: 120 }, keepNext: true,
    children: [new TextRun({ text: `${no} ${title}`, font: FONT, size: 26, bold: true })] });
}
const H4 = (title) => new Paragraph({ spacing: { before: 120, after: 80 }, keepNext: true,
  children: [new TextRun({ text: title, font: FONT, size: 24, bold: true })] });

// ---------- images ----------
function pngSize(file) {
  const b = fs.readFileSync(file);
  return { w: b.readUInt32BE(16), h: b.readUInt32BE(20) };
}
function figure(file, no, desc, maxWin = 6.0, maxHin = 7.6) {
  const full = path.join(FIG, file);
  const { w, h } = pngSize(full);
  let wi = maxWin, hi = wi * h / w;
  if (hi > maxHin) { hi = maxHin; wi = hi * w / h; }
  lof.push({ key: `f${no}`, no: `Figure ${no}`, desc });
  return [
    new Paragraph({ alignment: AlignmentType.CENTER, keepNext: true, spacing: { before: 120, after: 60 },
      children: [new ImageRun({ type: 'png', data: fs.readFileSync(full), transformation: { width: Math.round(wi * 96), height: Math.round(hi * 96) },
        altText: { title: `Figure ${no}`, description: desc, name: `fig${no}` } })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 240 },
      children: [new TextRun({ text: `Figure ${no}: ${desc}`, font: FONT, size: 22, bold: true })] }),
  ];
}

// ---------- tables ----------
const border = { style: BorderStyle.SINGLE, size: 4, color: '000000' };
const borders = { top: border, bottom: border, left: border, right: border };
function cell(text, width, head = false, align = AlignmentType.LEFT, size = 21) {
  const paras = String(text).split('\n').map(line => new Paragraph({ alignment: head ? AlignmentType.CENTER : align, spacing: { after: 0, line: 260 },
    children: runs(line, { size, run: head ? { bold: true } : {} }) }));
  return new TableCell({ borders, width: { size: width, type: WidthType.DXA }, verticalAlign: VerticalAlign.CENTER,
    shading: head ? { fill: 'D9E2F3', type: ShadingType.CLEAR, color: 'auto' } : undefined,
    margins: { top: 50, bottom: 50, left: 90, right: 90 }, children: paras });
}
function table(no, desc, headers, rows, fracs, size = 21) {
  lot.push({ key: `t${no}`, no: `Table ${no}`, desc });
  const total = TEXT_W;
  const widths = fracs.map(f => Math.round(f * total));
  widths[widths.length - 1] = total - widths.slice(0, -1).reduce((a, b) => a + b, 0);
  return [
    new Paragraph({ alignment: AlignmentType.CENTER, keepNext: true, spacing: { before: 160, after: 100 },
      children: [new TextRun({ text: `Table ${no}: ${desc}`, font: FONT, size: 22, bold: true })] }),
    new Table({ width: { size: total, type: WidthType.DXA }, columnWidths: widths,
      rows: [
        new TableRow({ tableHeader: true, cantSplit: true, children: headers.map((h, i) => cell(h, widths[i], true, AlignmentType.CENTER, size)) }),
        ...rows.map(r => new TableRow({ cantSplit: true, children: r.map((c, i) => cell(c, widths[i], false, AlignmentType.LEFT, size)) })),
      ] }),
    new Paragraph({ spacing: { after: 160 }, children: [] }),
  ];
}

// ---------- equations ----------
const r = (t) => new MR(t);
const frac = (n, d) => new MF({ numerator: n, denominator: d });
const sub = (c, s) => new MSub({ children: c, subScript: s });
const sup = (c, s) => new MSup({ children: c, superScript: s });
const sum = (c, lo, hi) => new MSum({ children: c, subScript: lo || [], superScript: hi || [] });
const sqrt = (c) => new MRad({ children: c });
const br = (c) => new MRB({ children: c });
let eqNo = 0;
const EQS = [];
function eq(latex) {
  eqNo += 1; EQS.push(latex);
  const file = path.join(__dirname, 'eq', `eq${eqNo}.png`);
  let img = new TextRun({ text: '[equation]', font: FONT });
  if (fs.existsSync(file)) {
    const { w, h } = pngSize(file);           // rendered at 300 dpi
    img = new ImageRun({ type: 'png', data: fs.readFileSync(file), transformation: { width: Math.round(w / 300 * 96), height: Math.round(h / 300 * 96) },
      altText: { title: `Equation ${eqNo}`, description: latex, name: `eq${eqNo}` } });
  }
  return new Paragraph({
    alignment: AlignmentType.LEFT, spacing: { before: 80, after: 160 },
    tabStops: [{ type: TabStopType.CENTER, position: 4320 }, { type: TabStopType.RIGHT, position: TEXT_W }],
    children: [new TextRun({ text: '\t', font: FONT }), img, new TextRun({ text: `\t(${eqNo})`, font: FONT, size: 24 })],
  });
}

// ---------- code listings ----------
const code = (lines) => lines.split('\n').map((l, i, a) => new Paragraph({
  spacing: { after: 0, line: 240 }, shading: { fill: 'F2F2F2', type: ShadingType.CLEAR, color: 'auto' },
  indent: { left: 200 },
  children: [new TextRun({ text: l.length ? l : ' ', font: 'Courier New', size: 17 })],
}));

// =====================================================================
//                              CONTENT
// =====================================================================
const TITLE = 'SENTINELEDGEAI: AN EDGE-AI NETWORK DETECTION AND RESPONSE APPLIANCE WITH AN ADAPTIVE FIREWALL FOR SMALL AND MEDIUM NETWORKS';
const TITLE_CASE = 'SentinelEdgeAI: An Edge-AI Network Detection and Response Appliance with an Adaptive Firewall for Small and Medium Networks';

// ---------------- title page ----------------
const titlePage = [
  new Paragraph({ spacing: { before: 600, after: 300 }, alignment: AlignmentType.CENTER,
    children: [new TextRun({ text: TITLE, font: FONT, size: 32, bold: true })] }),
  center('Project Stage - 1 Report (CS753PC)', 26, true, 300),
  center('Submitted', 24, false, 60),
  center('in partial fulfilment of the requirements for completion of Bachelor of Technology VII Semester', 24, false, 60),
  center('in', 24, false, 60),
  center('COMPUTER SCIENCE AND ENGINEERING', 28, true, 60),
  center('by', 24, false, 60),
  center('K. VISHWA', 26, true, 40),
  center('(23261A0590)', 24, false, 360),
  center('Under the guidance of', 24, false, 60),
  center('Dr. P. Poornima', 26, true, 40),
  center('(Assistant Professor)', 24, false, 900),
  center('DEPARTMENT OF COMPUTER SCIENCE AND ENGINEERING', 26, true, 40),
  center('MAHATMA GANDHI INSTITUTE OF TECHNOLOGY (A)', 26, true, 40),
  center('HYDERABAD - 500075, TELANGANA.', 24, true, 40),
  center('2026 – 2027', 24, true, 0),
];

// ---------------- front matter ----------------
const certificate = [
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 40 }, children: [new TextRun({ text: 'MAHATMA GANDHI INSTITUTE OF TECHNOLOGY', font: FONT, size: 30, bold: true })] }),
  center('(Affiliated to Jawaharlal Nehru Technological University Hyderabad)', 22, false, 20),
  center('Gandipet, Hyderabad-500 075, Telangana (India)', 22, false, 500),
  center('CERTIFICATE', 30, true, 400),
  P(`This is to certify that the thesis entitled "${TITLE_CASE}" being submitted by Mr. KOKKIRENI VISHWA bearing Reg. No. 23261A0590 in partial fulfillment for the award of Bachelor of Technology in Computer Science and Engineering to the Mahatma Gandhi Institute of Technology (A), Hyderabad is a record of bonafide work carried out by him under our guidance and supervision, at our organization/institution.`),
  P('The results embodied in this thesis have not been submitted to any other University or Institute for the award of any degree or diploma.', { after: 1400 }),
  new Paragraph({ tabStops: [{ type: TabStopType.RIGHT, position: TEXT_W }], spacing: { after: 0 },
    children: [new TextRun({ text: 'Signature of Supervisor\tSignature of HOD', font: FONT, size: 24, bold: true })] }),
  new Paragraph({ tabStops: [{ type: TabStopType.RIGHT, position: TEXT_W }], spacing: { after: 0 },
    children: [new TextRun({ text: 'Dr. P. Poornima\tDr. T V Rajini Kanth', font: FONT, size: 24 })] }),
  new Paragraph({ tabStops: [{ type: TabStopType.RIGHT, position: TEXT_W }], spacing: { after: 1200 },
    children: [new TextRun({ text: 'Assistant Professor, Dept. of CSE\tProfessor & HOD, Dept. of CSE', font: FONT, size: 24 })] }),
  center('External Examiner', 24, true, 0),
];
const declaration = [
  P(`I hereby declare that the work described in this report, entitled "${TITLE_CASE}" which is being submitted by me in partial fulfillment for the award of Bachelor of Technology (B.Tech.) in the Department of Computer Science and Engineering to the Mahatma Gandhi Institute of Technology (A), Hyderabad-500075, T.S. is the result of investigations carried out by me under the guidance of Dr. P. Poornima, Assistant Professor, Department of Computer Science and Engineering.`),
  P('The work is original and has not been submitted for any Degree/Diploma of this or any other university.', { after: 1400 }),
  P('**KOKKIRENI VISHWA**', { align: AlignmentType.RIGHT, after: 0 }),
  P('23261A0590', { align: AlignmentType.RIGHT }),
];
const ack = [
  P('The satisfaction that accompanies the successful completion of any task would be incomplete without the mention of the people who made it possible, because success is the result of hard work and perseverance, but above all of encouraging guidance. I acknowledge all those whose guidance and encouragement served as a beacon light and crowned my efforts with success.'),
  P('I would like to express my sincere thanks to Prof. G. Chandra Mohan Reddy, Principal, MGIT, for providing the working facilities in the college.'),
  P('I wish to express my sincere thanks and gratitude to Dr. T V Rajini Kanth, Professor and HOD, Department of CSE, MGIT, for all the timely support and valuable suggestions during the period of the project.'),
  P('I am extremely thankful to Dr. P. Poornima, Assistant Professor, Department of CSE and Dr. CH. Ramesh Babu, Assistant Professor, Department of CSE, Project Stage-1 coordinators, for guiding us through this project.'),
  P('Finally, I would also like to thank all the faculty and staff of the CSE Department who helped me directly or indirectly in completing this project.', { after: 1000 }),
  P('**KOKKIRENI VISHWA**', { align: AlignmentType.RIGHT, after: 0 }),
  P('(23261A0590)', { align: AlignmentType.RIGHT }),
];
const abstract = [
  PA('Small and medium organisations, factories, clinics, schools and branch offices face the same network attacks as large enterprises, but they rarely have a security operations centre, and enterprise network detection and response (NDR) products are too expensive and too complex for them. Their protection is usually limited to a router firewall and endpoint antivirus, which rely on known signatures and do not see a compromised camera, printer or programmable logic controller talking to other machines inside the network. This project presents **SentinelEdgeAI**, an offline, low-cost network detection and response appliance built on a Raspberry Pi 5 sensor and an optional NVIDIA Jetson Orin Nano "brain". The appliance captures packet headers from a switch mirror port or an inline bridge, assembles them into bidirectional flows, extracts flow features and analyses every flow with several independent detectors: a per-device adaptive baseline with a Z-score test, an Isolation Forest, a reconstruction-error autoencoder, a behavioural fingerprint with drift detection, and rule-based detectors for port scans, host sweeps, brute force, beaconing, jittered command-and-control check-ins, data exfiltration, DNS tunnelling, domain-generation algorithms, Windows/Active Directory abuse and industrial (OT) protocol misuse. A fusion stage combines their outputs into a 0–100 risk score with a calibrated noisy-OR confidence, a MITRE ATT&CK technique and a plain-language explanation, and a graduated response playbook (alert, rate limit, contain, block, quarantine) applies time-limited nftables rules under strict safety gates: dry run by default, protected hosts that are never restricted, operator approval above a risk threshold and a fail-open watchdog. All processing runs on site; no traffic leaves the network.'),
  PA('The system is evaluated with 1,084 automated tests (1,076 passed, 8 skipped, none failed), 62 firewall-enforcement checks against the real Linux kernel (all passed), security scans (no high-severity static-analysis findings and no known vulnerable dependencies), a labelled synthetic network (42 of 42 attacks detected with no false positives on 73,023 benign events), four days of the public CIC-IDS2017 dataset (brute force, port scan and infiltration detected with 0.02–0.05% false positives per benign flow), and a reproducible lab capture on which it detected 9 of 11 attacks against 3 of 11 for Suricata 7 with the Emerging Threats Open ruleset on the same traffic, showing that behaviour-based and signature-based detection are complementary. On a Raspberry Pi 5 the optimised AF_PACKET capture path sustains about 110,000–121,000 packets per second and a full per-flow decision takes 0.15–0.26 ms, and memory stays bounded under a 322,000 packet-per-second SYN flood.'),
  new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { line: 360, before: 120 }, children: [
    new TextRun({ text: 'Keywords -- ', bold: true, font: FONT, size: 24 }),
    new TextRun({ text: 'Network detection and response (NDR), intrusion detection, edge AI, anomaly detection, Isolation Forest, autoencoder, behavioural baselining, risk fusion, adaptive firewall, MITRE ATT&CK, Raspberry Pi 5, Jetson Orin Nano, CIC-IDS2017.', italics: true, font: FONT, size: 24 }) ] }),
];

// abbreviations
const abbrevs = [
  ['AD', 'Active Directory'], ['AF_PACKET', 'Linux raw packet socket family'], ['API', 'Application Programming Interface'],
  ['CA', 'Certificate Authority'], ['CEF', 'Common Event Format'], ['CIC-IDS2017', 'Canadian Institute for Cybersecurity Intrusion Detection Dataset 2017'],
  ['CV', 'Coefficient of Variation'], ['DFD', 'Data Flow Diagram'], ['DGA', 'Domain Generation Algorithm'], ['DHCP', 'Dynamic Host Configuration Protocol'],
  ['DNS', 'Domain Name System'], ['DR', 'Detection Rate'], ['ET Open', 'Emerging Threats Open ruleset'], ['FPR', 'False Positive Rate'],
  ['HA', 'High Availability'], ['ICS', 'Industrial Control System'], ['IDS / IPS', 'Intrusion Detection / Prevention System'], ['IF / iForest', 'Isolation Forest'],
  ['IoT', 'Internet of Things'], ['JA3 / JA4', 'TLS client fingerprinting methods'], ['LDAP', 'Lightweight Directory Access Protocol'], ['MFA', 'Multi-Factor Authentication'],
  ['MITRE ATT&CK', 'MITRE Adversarial Tactics, Techniques and Common Knowledge'], ['ML', 'Machine Learning'], ['MLP', 'Multi-Layer Perceptron'], ['MSP', 'Managed Service Provider'],
  ['mTLS', 'Mutual Transport Layer Security'], ['NDR', 'Network Detection and Response'], ['NIDS', 'Network Intrusion Detection System'], ['OIDC', 'OpenID Connect'],
  ['OT', 'Operational Technology'], ['PLC', 'Programmable Logic Controller'], ['RBAC', 'Role-Based Access Control'], ['REST', 'Representational State Transfer'],
  ['SAML', 'Security Assertion Markup Language'], ['SBOM', 'Software Bill of Materials'], ['SIEM', 'Security Information and Event Management'], ['SME / SMB', 'Small and Medium Enterprise / Business'],
  ['SNI', 'Server Name Indication'], ['SOC', 'Security Operations Centre'], ['SSO', 'Single Sign-On'], ['STIX / TAXII', 'Structured Threat Information Expression / Trusted Automated Exchange of Intelligence Information'],
  ['TLS', 'Transport Layer Security'], ['TOTP', 'Time-based One-Time Password'], ['TTD', 'Time To Detect'], ['TTL', 'Time To Live'], ['VLAN', 'Virtual Local Area Network'],
];

// =====================================================================
//                              CHAPTERS
// =====================================================================
const ch1 = [
  ...chapter(1, 'INTRODUCTION'),
  H2('1.1', 'INTRODUCTION'),
  P('Computer networks are now the backbone of every organisation, from a five-person accounting office to a factory floor full of programmable logic controllers. Every one of these networks carries a mix of laptops, phones, printers, IP cameras, smart TVs, building-management systems and industrial controllers, many of which cannot run security software of their own. Attackers exploit exactly these devices: an IP camera with old firmware, an unpatched network-attached storage box or a guest phone can become the foothold from which an attacker scans the network, guesses passwords, moves laterally to valuable servers and finally steals or encrypts data.'),
  H3('1.1.1', 'Network Threats Facing Small Organisations'),
  P('Ransomware gangs, botnets such as Mirai [16] and credential-stealing campaigns do not distinguish between large and small victims. Small and medium enterprises (SMEs), clinics, schools and operational-technology (OT) sites are often attacked *because* they are easier targets: they have flat networks, many unmanaged devices and nobody watching the traffic. Typical attack stages that are visible on the network include reconnaissance (port scans and host sweeps), credential attacks (brute force, Kerberoasting), command-and-control traffic (periodic beaconing, DNS tunnelling, domain-generation algorithms) and data exfiltration (large uploads to new external hosts).'),
  H3('1.1.2', 'Limits of Signature-Based Protection'),
  P('Traditional network protection relies on perimeter firewalls and signature-based intrusion detection systems such as Snort [29] and Suricata, which compare traffic with a database of known attack patterns. Signatures are precise for known exploits, but they cannot recognise a new attack, a compromised device that behaves "legitimately" at the protocol level, or encrypted command-and-control traffic. They also see mainly the traffic that crosses the perimeter, not a hacked camera talking to a PC inside the same switch. Enterprise network detection and response (NDR) products add behavioural analytics, but they are priced, sized and staffed for organisations that have a security operations centre (SOC).'),
  H3('1.1.3', 'Motivation'),
  P('The motivation for this project is to bring behaviour-based network detection *and* safe, automatic response to networks that have no security team. Such a system has to be cheap, run entirely on site without a cloud subscription, explain its decisions in plain language, and, above all, never break the network it is protecting. Low-cost edge hardware such as the Raspberry Pi 5 and the NVIDIA Jetson Orin Nano now has enough processing power to capture traffic, run classical machine-learning models in well under a millisecond per flow, and enforce firewall rules, which makes such an appliance practical.'),
  H2('1.2', 'PROBLEM DEFINITION'),
  P('Given the packet traffic of a small or medium network observed from a switch mirror port or an inline position, the problem is to detect attacks and compromised devices in real time, to quantify and explain how dangerous each finding is, and to respond automatically within limits set by the administrator, using inexpensive edge hardware and without sending any data off site. The specific challenges are:'),
  B('Signature-based tools miss new attacks and behaviour that is malicious only in context (for example a camera that suddenly contacts 37 new internal hosts).'),
  B('Normal behaviour differs from device to device and from hour to hour, so one global threshold produces either many false alarms or missed attacks.'),
  B('Individual anomaly detectors are noisy; acting on a single odd flow would block legitimate users, so evidence must be combined and confirmed before any response.'),
  B('Automatic blocking is dangerous: a wrong rule on the gateway, DNS server or a production controller can stop the whole site, so every response must be bounded, reversible and auditable.'),
  B('The appliance must keep up with real traffic on a Raspberry Pi, stay within memory limits under floods, and protect its own management plane, models and updates from tampering.'),
  H2('1.3', 'OBJECTIVES OF THE PROJECT'),
  B('To design a real-time packet-capture and flow-assembly pipeline on a Raspberry Pi 5 that inspects only packet headers and handles typical small-network traffic rates.'),
  B('To develop a multi-detector analysis layer that learns per-device and per-hour normal behaviour (adaptive baselines, Isolation Forest, autoencoder, behavioural fingerprints) and detects specific attack behaviours (scans, brute force, beaconing, exfiltration, DNS abuse, lateral movement, OT misuse).'),
  B('To formulate a risk-fusion method that combines detector outputs into a 0–100 risk score with a calibrated confidence, a MITRE ATT&CK mapping and a plain-language explanation, and that confirms findings before automatic action.'),
  B('To build a graduated, safety-gated response engine (alert, rate limit, contain, block, quarantine) with time-limited rules, protected hosts, operator approval and fail-open behaviour.'),
  B('To provide a secure web console and REST API with role-based access, multi-factor authentication and a tamper-evident audit log, plus integrations with SIEM, ticketing and notification systems.'),
  B('To support a two-node (sensor + brain) architecture with mutual TLS and signed commands, and a signed model and software supply chain.'),
  B('To evaluate detection quality, false positives, latency and throughput on public datasets, a reproducible lab capture compared with Suricata, and an automated test suite.'),
  H2('1.4', 'EXISTING SYSTEM'),
  P('Organisations without a security team typically depend on (i) a consumer or small-business router with a stateful firewall, (ii) antivirus on Windows endpoints, and sometimes (iii) an open-source signature IDS such as Snort [29] or Suricata, or a network monitor such as Zeek (formerly Bro) [30]. Large organisations use commercial NDR platforms that add machine-learning analytics and SOC workflows. The drawbacks of the existing systems for the target users are:'),
  B('Signature IDSs detect known payloads but not novel or behaviour-only attacks, and produce alerts that need an expert to interpret and act on [22], [8].'),
  B('Router firewalls and endpoint antivirus do not see east–west traffic between internal devices, and cannot protect devices such as cameras, printers and PLCs that cannot run an agent.'),
  B('Commercial NDR products are expensive, frequently cloud-dependent (traffic metadata leaves the site), and assume a SOC to triage alerts and decide on responses.'),
  B('Most research NIDS prototypes stop at a classification score; they do not explain alerts, do not respond, and are seldom evaluated for running cost, throughput or safety on low-power hardware [4].'),
  H2('1.5', 'PROPOSED SYSTEM'),
  P('The proposed system, SentinelEdgeAI, is a plug-in appliance that learns how every device on the network normally behaves, detects deviations and known attack behaviours in real time, explains each alert, and responds within bounds set by the administrator. For every finished flow the system (i) extracts flow features, (ii) runs several independent detectors, (iii) fuses their outputs into a risk score, confidence, MITRE ATT&CK technique and explanation, (iv) updates a per-device trust score, (v) chooses a playbook step and applies a time-limited firewall rule when the finding is confirmed and policy allows, and (vi) stores, displays and exports the result. The advantages of the proposed system are:'),
  B('**Behaviour-based and offline:** detects new attacks without signatures or labelled attack data, and all processing stays on site.'),
  B('**Explainable:** every alert lists its evidence (for example "probed 37 new hosts on ports 22/23/445/3389") and the features furthest from the learned baseline.'),
  B('**Safe automation:** dry run and monitor mode by default, protected hosts that are never restricted, rules that always expire, operator approval for high-impact actions, one-click rollback and a fail-open watchdog.'),
  B('**Low cost and scalable:** a single Raspberry Pi 5 for small sites, a Pi sensor plus Jetson brain for larger ones, several sensors per brain, and a fleet console for many sites.'),
  B('**Complementary:** Suricata or Zeek output can be fed in as one more detector, combining signature and behaviour detection.'),
  H2('1.6', 'REQUIREMENTS SPECIFICATION'),
  H3('1.6.1', 'Software Requirements'),
  ...table('1.1', 'Software Requirements', ['Component', 'Specification'], [
    ['Operating System', 'Raspberry Pi OS 64-bit (Bookworm, Python 3.11 or Trixie, Python 3.13); JetPack/Ubuntu on Jetson; any Linux or macOS for development'],
    ['Programming Language', 'Python 3.11 or later (back end, detection, enforcement); JavaScript (React 18) for the console'],
    ['Packet Capture', 'Linux AF_PACKET raw sockets (fast path); Scapy 2.7 for deep inspection; optional Zeek / Suricata input'],
    ['Machine Learning', 'scikit-learn 1.8 (Isolation Forest, MLP autoencoder), NumPy 2.4, SciPy 1.17, joblib'],
    ['Web Back End', 'FastAPI 0.136, Uvicorn, WebSockets, Pydantic'],
    ['Web Front End', 'React 18.2, Cytoscape.js (network map), Recharts, Vite build'],
    ['Security Libraries', 'cryptography (Ed25519, X.509), argon2-cffi (password hashing), signxml (SAML), ldap3, segno (TOTP QR codes)'],
    ['Storage', 'SQLite (single device) or PostgreSQL (HA, fleet)'],
    ['Enforcement', 'nftables or iptables (IPv4 and IPv6), systemd services and timers'],
    ['Monitoring / Testing', 'Prometheus client, Grafana; pytest, Linux network namespaces, Docker (Keycloak, Elasticsearch, TheHive live tests), Bandit, pip-audit'],
  ], [0.28, 0.72]),
  H3('1.6.2', 'Hardware Requirements'),
  ...table('1.2', 'Hardware Requirements', ['Component', 'Minimum / Recommended'], [
    ['Sensor', 'Raspberry Pi 5 (8 GB recommended; Pi 4 supported) with active cooler'],
    ['Brain (optional)', 'NVIDIA Jetson Orin Nano 8 GB developer kit, or the Pi itself in the Lite profile'],
    ['Storage', '64 GB A2 microSD or NVMe (Pi); 256 GB NVMe SSD (Jetson)'],
    ['Network', 'Switch with a mirror (SPAN) port for passive mode; two gigabit Ethernet ports (on-board + USB 3 adapter) for inline bridge mode; optional bypass NIC'],
    ['Power', '5 V 5 A USB-C for the Pi; 19 V adapter for the two-node kit'],
    ['Client', 'Any computer with a modern web browser (HTTPS); no software installed'],
    ['Cost', 'About USD 350 for the Pi + Jetson boards; about USD 540 for the complete two-node kit with enclosure, switch board and power parts'],
  ], [0.28, 0.72]),
];

// ---------------- Literature survey (newest to oldest) ----------------
const LIT = [
  ['[1]', 'Flood et al. (2024)', 'Public NIDS benchmark datasets', 'Identifies design smells in benchmark NIDS datasets (simulation artefacts, labelling and feature flaws) that let models learn shortcuts', 'Dataset critique; no detector'],
  ['[2]', 'Apruzzese et al. (2023)', 'ML-NIDS literature, experiments on public data', 'SoK on pragmatic assessment of ML for network intrusion detection (labelling cost, deployment, practitioner needs)', 'Assessment framework, not a system'],
  ['[3]', 'Neto et al. (2023)', 'Traffic of 105 IoT devices, 33 attacks', 'CICIoT2023 real-time dataset and benchmark for large-scale IoT attacks', 'CSV features lack addresses; flow detectors need the PCAPs'],
  ['[4]', 'Arp et al. (2022)', 'Security ML papers', 'Ten common pitfalls of ML in security (sampling bias, data snooping, lab-only evaluation)', 'Methodology guidance only'],
  ['[5]', 'Newman et al. (2022)', 'Software artifacts', 'Sigstore: keyless signing and transparency log for software', 'Signing only; not runtime model checks'],
  ['[6]', 'Engelen et al. (2021)', 'CIC-IDS2017 flows', 'Found and corrected labelling and flow-construction errors in CIC-IDS2017', 'Dataset audit only'],
  ['[7]', 'Rose et al. (2020)', 'Enterprise architecture', 'NIST SP 800-207 Zero Trust Architecture', 'Framework; no concrete algorithm'],
  ['[8]', 'Khraisat et al. (2019)', 'IDS literature, datasets', 'Survey of signature and anomaly IDS techniques, datasets and evasion', 'Survey; no deployable design'],
  ['[9]', 'Vinayakumar et al. (2019)', 'KDD99, NSL-KDD, UNSW-NB15, CIC-IDS2017', 'Deep neural networks for NIDS and HIDS (scale-hybrid IDS)', 'Heavy models; labelled data; no response'],
  ['[10]', 'Ring et al. (2019)', 'Public NIDS datasets', 'Survey and comparison of 34 network-based intrusion detection datasets', 'No dataset is fully realistic'],
  ['[11]', 'Mirsky et al. (2018)', 'Packet statistics', 'Kitsune: online ensemble of autoencoders for NIDS on a Raspberry Pi', 'Detection only; no fusion with rules, no response'],
  ['[12]', 'Sharafaldin et al. (2018)', 'Labelled lab traffic', 'CIC-IDS2017 dataset with benign and attack traffic and flow features', 'Synthetic lab; labelling issues reported later [6]'],
  ['[13]', 'Shone et al. (2018)', 'KDD99 / NSL-KDD features', 'Non-symmetric deep autoencoder + Random Forest for NIDS', 'Old datasets; supervised labels needed'],
  ['[14]', 'Meidan et al. (2018)', 'IoT device traffic statistics', 'N-BaIoT: per-device deep autoencoders detect IoT botnet traffic', 'Per-device model training; IoT botnets only'],
  ['[15]', 'Strom et al. (2018)', 'Adversary behaviour reports', 'MITRE ATT&CK knowledge base of tactics and techniques', 'Taxonomy, not a detector'],
  ['[16]', 'Antonakakis et al. (2017)', 'Scans, honeypots, C2 data', 'Measurement study of the Mirai IoT botnet', 'Characterisation; no detector'],
  ['[17]', 'McMahan et al. (2017)', 'Distributed client data', 'Federated Averaging: train a shared model without moving data', 'Generic ML; not security-specific'],
  ['[18]', 'Buczak & Guven (2016)', 'IDS literature', 'Survey of data-mining and ML methods for intrusion detection', 'Mostly offline accuracy on old datasets'],
  ['[19]', 'Moustafa & Slay (2015)', 'Hybrid real/synthetic traffic', 'UNSW-NB15 dataset with nine attack families and 49 features', 'Dataset only; attacks generated by one tool'],
  ['[20]', 'Hofstede et al. (2014)', 'Packet capture, NetFlow/IPFIX', 'Tutorial on flow export, collection and analysis', 'Flow metering only; no detection'],
  ['[21]', 'Antonakakis et al. (2012)', 'DNS NXDOMAIN traffic', 'Pleiades: detects DGA-based malware from clusters of failed lookups', 'Needs ISP-scale DNS visibility'],
  ['[22]', 'Sommer & Paxson (2010)', 'NIDS literature, operational experience', 'Why ML-based NIDS fail outside the lab (cost of errors, semantic gap, traffic diversity)', 'Position paper; no system proposed'],
  ['[23]', 'Samuel et al. (2010)', 'Software update systems', 'The Update Framework (TUF): survivable key compromise for updates', 'Framework; integration left to systems'],
  ['[24]', 'García-Teodoro et al. (2009)', 'Anomaly-based NIDS techniques', 'Survey of statistical, knowledge-based and ML anomaly detection and open challenges', 'Survey; no response or deployment aspects'],
  ['[25]', 'Chandola et al. (2009)', 'Generic data', 'Survey of anomaly-detection techniques (classification, nearest neighbour, clustering, statistical)', 'Not specific to network traffic'],
  ['[26]', 'Tavallaee et al. (2009)', 'KDD Cup 99 records', 'Analysis of KDD99 flaws and the improved NSL-KDD dataset', 'Outdated traffic and attacks'],
  ['[27]', 'Liu, Ting & Zhou (2008)', 'Numeric feature vectors', 'Isolation Forest: anomalies isolated by short average path lengths in random trees', 'Global model; no per-entity context or explanation'],
  ['[28]', 'Scarfone & Mell (2007)', 'IDPS technologies', 'NIST SP 800-94 guide to intrusion detection and prevention systems', 'Guidance; predates modern ML'],
  ['[29]', 'Roesch (1999)', 'Packet payloads and headers', 'Snort: lightweight rule-based signature NIDS with a packet decoder and detection engine', 'Detects only known patterns; rules need expert maintenance'],
  ['[30]', 'Paxson (1999)', 'Live packet stream', 'Bro (Zeek): event engine plus policy scripts for real-time network monitoring', 'Policy scripts hand-written; no learning of normal behaviour'],
  ['[31]', 'Welford (1962)', 'Streaming numeric data', 'Numerically stable one-pass mean and variance', 'Statistics method only'],
];
const ch2 = [
  ...chapter(2, 'LITERATURE SURVEY'),
  P('This chapter reviews 31 works on network intrusion detection, machine learning for security, datasets and evaluation, threat behaviour, response and secure distribution. They are presented from the newest to the oldest, grouped into four periods, and for each work we state what this project took from it. Table 2.1 summarises all of them in the same order.'),
  H2('2.1', 'RECENT WORK (2020 – 2024)'),
  P('Flood et al. [1] (2024) examined the benchmark datasets most used to evaluate NIDS and identified "design smells": artefacts of how the traffic was simulated, labelled and turned into features that allow a model to score well by learning shortcuts rather than attack behaviour. Apruzzese et al. [2] (2023) systematised how ML-based NIDS should be assessed in practice, arguing that labelling cost, deployability and what practitioners actually need matter as much as detection scores. *From these two works we adopted* an evaluation that does not rely on per-flow accuracy on one dataset: we use detectors that need no labelled attacks, score detection per attack instance with time-to-detect, and test on a public dataset, a reproducible lab capture and a same-traffic comparison with a deployed tool.'),
  P('Neto et al. [3] (2023) released **CICIoT2023**, traffic from 105 IoT devices under 33 attacks grouped in seven categories, to benchmark large-scale IoT attack detection. Its published CSV files contain per-window features without addresses, which flow detectors cannot use, so our evaluation harness includes a loader that explains this and evaluates the dataset\'s PCAP files instead. Arp et al. [4] (2022) list ten pitfalls of machine learning in security, including sampling bias, data snooping, lab-only evaluation and inappropriate baselines; following them, we report false positives per benign flow **and** per benign source, compare against a real baseline on the same traffic, and state clearly what the synthetic results do and do not prove.'),
  P('Newman et al. [5] (2022) describe **Sigstore**, which makes signing and verifying software artifacts practical through short-lived certificates and a transparency log; we sign every release package with Sigstore/cosign. Engelen et al. [6] (2021) found labelling and flow-construction errors in CIC-IDS2017, such as attack labels applied to ordinary flows; we met exactly this artefact in the port-scan day and document it in Section 4.4. The NIST **Zero Trust Architecture** by Rose et al. [7] (2020) argues that no device should be trusted because of its network location and that access should depend on continuously evaluated trust; we adopted this as a 0–100 per-device trust score with reasons and as *containment*, which limits a misbehaving device to the peers and ports it normally uses instead of cutting it off.'),
  H2('2.2', 'DEEP LEARNING, EDGE DETECTION AND DATASETS (2017 – 2019)'),
  P('Khraisat et al. [8] (2019) survey signature-based and anomaly-based IDS techniques, datasets and evasion, and note that most published work reports offline accuracy rather than deployable systems. Vinayakumar et al. [9] (2019) apply deep neural networks to KDD99, NSL-KDD, UNSW-NB15 and CIC-IDS2017 with high accuracy under supervised labels. Ring et al. [10] (2019) compare 34 public NIDS datasets and conclude that none is fully realistic, so several should be used. We did not adopt supervised deep models, because labelled attack data is not available on a customer network and such models are hard to explain; we did adopt the advice to evaluate on more than one source.'),
  P('Mirsky et al. [11] (2018) showed with **Kitsune** that an ensemble of small autoencoders can detect attacks online on a Raspberry Pi, and Meidan et al. [14] (2018) showed with **N-BaIoT** that per-device autoencoders detect IoT botnet traffic. *From these we adopted* the autoencoder idea — learn to reconstruct normal flows and flag high reconstruction error — with a small 16-6-16 network and a 99.5th-percentile threshold, and the confirmation that a Raspberry Pi is a viable platform. Shone et al. [13] (2018) combine a non-symmetric deep autoencoder with a Random Forest on NSL-KDD. Sharafaldin et al. [12] (2018) generated **CIC-IDS2017**, five days of realistic benign traffic with brute force, DoS, web attacks, infiltration, botnet and port-scan attacks, which is our main public evaluation dataset (TrafficLabelling variant, which keeps addresses and timestamps). Strom et al. [15] (2018) describe **MITRE ATT&CK**, the common taxonomy of adversary tactics and techniques; every finding in our system carries an ATT&CK (or ATT&CK for ICS) technique identifier.'),
  P('Antonakakis et al. [16] (2017) measured the **Mirai** botnet, which infected hundreds of thousands of cameras and routers through default credentials and scanned aggressively; the scanning and credential-guessing behaviour of compromised IoT devices is exactly what our port-scan, host-sweep and brute-force detectors look for. McMahan et al. [17] (2017) introduced **federated averaging**, which trains a shared model from model updates without moving raw data; we use it so that several sites can train the autoencoder together without sharing traffic.'),
  H2('2.3', 'MACHINE LEARNING FOR INTRUSION DETECTION (2008 – 2016)'),
  P('Buczak and Guven [18] (2016) survey data-mining and machine-learning methods for intrusion detection. Moustafa and Slay [19] (2015) created **UNSW-NB15**, with nine attack families and 49 features; the project includes a loader for its per-flow files. Hofstede et al. [20] (2014) explain flow metering — aggregating packets by 5-tuple with idle and active timeouts — which is the basis of our bidirectional flow table with a 30-second idle timeout. Antonakakis et al. [21] (2012) showed with **Pleiades** that malware using domain-generation algorithms produces many failed (NXDOMAIN) lookups of random-looking names; we use a per-source version of this idea combined with Shannon entropy, vowel ratio and consonant-run features.'),
  P('Sommer and Paxson [22] (2010) explain why machine learning struggles in operational intrusion detection: errors are very costly, there is a large semantic gap between an "anomaly" and an actionable incident, and network traffic is highly diverse. Their recommendations — keep the scope narrow, understand what the model detects and explain the results — shaped our design directly: each detector answers a narrow question, and each alert carries its evidence. Samuel et al. [23] (2010) designed **The Update Framework (TUF)** so that software updates survive key compromise through signed, expiring metadata and role separation; our update channels are signed with an Ed25519 key pinned on each device and refuse expired or unsigned metadata.'),
  P('García-Teodoro et al. [24] (2009) and Chandola et al. [25] (2009) survey anomaly-detection techniques — statistical, knowledge-based and machine-learning — and stress that anomaly detection can find novel attacks but suffers from high false-positive rates and from the difficulty of defining "normal". This motivated our per-device, per-protocol and per-hour baselines rather than one global model. Tavallaee et al. [26] (2009) showed that the classic KDD Cup 99 data set has redundant records and unrealistic distributions and proposed NSL-KDD, which is why we did not use KDD-era datasets. Liu, Ting and Zhou [27] (2008) proposed the **Isolation Forest**, which isolates anomalies with random axis-parallel splits so that anomalous points have short average path lengths. It needs no labelled attacks and is cheap to evaluate, so we use it as one of our unsupervised detectors and compile the trained forest into flat arrays for sub-millisecond scoring on the Pi.'),
  H2('2.4', 'FOUNDATIONAL WORK (BEFORE 2008)'),
  P('The NIST guide to intrusion detection and prevention systems by Scarfone and Mell [28] (2007) defines the deployment models (passive sensor versus inline prevention), management and response capabilities of an IDPS; our passive (mirror-port) and inline (bridge) placements and the "alert first, prevent later" rollout follow this guidance. Roesch [29] (1999) introduced **Snort**, a lightweight rule-driven NIDS that decodes packets and matches them against attack signatures, and Paxson [30] (1999) introduced **Bro** (now Zeek), which separates a high-speed event engine from a policy-script interpreter. *From these we adopted* the separation between a fast capture/event layer and a slower analysis layer; we use Suricata (Snort\'s successor family) as the baseline in our lab comparison and accept Suricata and Zeek output as additional inputs. Finally, Welford [31] (1962) gives a numerically stable single-pass method for running mean and variance, which we use for the hour-of-day seasonal baselines.'),
  H2('2.5', 'SUMMARY OF THE LITERATURE SURVEY'),
  P('Table 2.1 summarises the reviewed works from the newest to the oldest: the inputs each one uses, its method or contribution, and its main limitation with respect to the goals of this project.'),
  ...table('2.1', 'Summary of the Literature Survey (Newest to Oldest)', ['Ref.', 'Authors (Year)', 'Inputs', 'Method / Contribution', 'Limitation'], LIT, [0.07, 0.17, 0.2, 0.31, 0.25], 19),
  H2('2.6', 'RESEARCH GAP'),
  P('The literature shows strong progress in signature-based detection, unsupervised anomaly detection, deep-learning NIDS, datasets and evaluation methodology, but these threads are rarely combined into a system that the target users can actually run. In particular:'),
  B('Most ML-based NIDS research reports detection accuracy on offline datasets, and recent work [1], [2], [4] shows that such scores are easily inflated by dataset artefacts; few works combine several complementary detectors, fuse them into a calibrated, explained risk score, and measure time-to-detect and false positives per source.'),
  B('Detection and response are treated separately: research prototypes stop at an anomaly score, while production firewalls act on static rules. Safe, graduated, automatically expiring response with protected hosts and human approval is largely unaddressed.'),
  B('Lightweight edge deployments (for example Kitsune [11]) show that detection is feasible on a Raspberry Pi, but not a complete appliance with a secure management plane, signed models and updates, two-node operation and bounded memory under floods.'),
  B('Behaviour-based and signature-based detection are usually presented as alternatives; there is little evidence comparing them on the *same* traffic.'),
  P('This project addresses the gap with an offline edge appliance that integrates multiple detectors, risk fusion with confirmation and explanation, a per-device trust score, a safety-gated graduated response, and a secured supply chain, and evaluates it on public data, against Suricata on identical traffic, and for throughput on the target hardware.'),
];

// ---------------- Methodology ----------------
const ch3 = [
  ...chapter(3, 'METHODOLOGY'),
  H2('3.1', 'OVERALL SYSTEM ARCHITECTURE'),
  P('SentinelEdgeAI is organised in two logical roles that can run on one or two devices. The **sensor** (Raspberry Pi 5) is the "eyes and hands": it captures traffic, builds flows and features, runs the light-weight detectors and enforces firewall rules. The **brain** (Jetson Orin Nano, or the same Pi in the single-device *Lite* profile) is the "mind and control room": it runs the models, fuses risk, decides on responses, stores history and hosts the web console and API. Figure 3.1 shows the complete architecture, from network traffic through detection and fusion to enforcement, storage, the console and external integrations.'),
  ...figure('fig3_1_arch.png', '3.1', 'Overall Architecture of SentinelEdgeAI (Sensor and Brain)', 6.0, 7.5),
  P('The appliance supports two placements. In **passive mode** the switch sends a copy of all traffic to the Pi through a mirror (SPAN) port; the Pi sees everything but is not in the path, so it can alert but cannot stop traffic between other machines. In **inline mode** traffic flows *through* the Pi, which acts as a two-port bridge, so it can block, contain or quarantine any device; a fail-open watchdog and an optional hardware bypass keep traffic flowing if the appliance fails. The deployment profiles are *Lite* (one Pi), *Standard* (Pi + Jetson), *Multi-sensor/HA* (several Pis, one or two brains on PostgreSQL) and *Fleet* (many sites reporting to one console).'),
  H2('3.2', 'DATA FLOW DIAGRAMS'),
  P('The Level-0 data flow diagram (context diagram) in Figure 3.2 shows the system as a single process and its external entities: the monitored network, the administrator, optional threat-intelligence feeds and external SIEM/ticketing services.'),
  ...figure('fig3_2_dfd0.png', '3.2', 'Data Flow Diagram (DFD Level-0)', 6.0),
  P('Figure 3.3 decomposes the system into eight processes and four data stores. Packets are captured (1.0), assembled into flows (2.0) and converted into feature vectors (3.0). The detection process (4.0) reads and updates the baselines and device profiles (D1) and loads verified models from the signed registry (D3). Findings are fused (5.0) and stored with the flows and incidents (D2). The response process (6.0) applies the policy and playbook (D4), may wait for administrator approval, and sends time-limited rules to enforcement (7.0). The console and reports (8.0) present the results to the administrator.'),
  ...figure('fig3_3_dfd1.png', '3.3', 'Data Flow Diagram (DFD Level-1)', 3.6, 8.2),
  H2('3.3', 'FLOW DIAGRAM OF THE DETECTION AND RESPONSE PROCESS'),
  P('Figure 3.4 shows the processing of one flow from capture to response. Packets update the flow table until the flow has been idle for 30 seconds (or is evicted when the table is full); the finished flow is then scored by all detectors, fused, and — only if the fused risk is high, the finding is confirmed, the device is not protected and, where required, an operator has approved — a time-limited action is applied. Every outcome is stored, streamed to the console and exported.'),
  ...figure('fig3_4_flow.png', '3.4', 'Flow Diagram of Per-Flow Detection and Response', 4.3, 8.0),
  H2('3.4', 'PACKET CAPTURE AND FLOW ASSEMBLY'),
  P('The capture module reads frames from the network interface with a Linux **AF_PACKET** raw socket (8 MB receive buffer) and parses Ethernet, IPv4/IPv6, TCP and UDP headers with Python\'s `struct` module. Only headers are inspected: addresses, ports, sizes, timing and TCP flags; message contents are not stored. About 3% of packets that need deeper inspection (DNS, DHCP, ARP, TLS ClientHello, HTTP request lines, Kerberos/LDAP/SMB metadata and industrial protocols) are passed to Scapy-based dissectors and to per-packet detectors.'),
  P('Packets are grouped into **bidirectional flows** keyed by the unordered 5-tuple (source IP, source port, destination IP, destination port, protocol); the endpoint that sent the first packet is the *initiator*. The flow table is an ordered dictionary kept in order of last activity. A flow ends after 30 s of silence. For flood safety the table holds at most 100,000 active flows (`SENTINEL_MAX_FLOWS`); when full, the least recently active flow is evicted, and up to 500 evicted flows per second are still scored, the rest only counted. The timeout scan runs once per second and stops at the first active flow.'),
  H2('3.5', 'FEATURE EXTRACTION'),
  P('Each finished flow becomes a feature vector describing its *shape*. With forward (initiator-to-responder) bytes and packets B~f~, P~f~ and backward bytes and packets B~b~, P~b~, the core features are:'),
  eq("D = t_{last} - t_{first},\\quad B = B_f + B_b,\\quad P = P_f + P_b"),
  eq("r_B = \\frac{B_f}{B_f + B_b},\\qquad r_P = \\frac{P_f}{P_f + P_b}"),
  ...table('3.1', 'Flow Features Used by the Detectors', ['Feature', 'Definition', 'Used for'], [
    ['Duration D', 'Time between first and last packet (s)', 'Long or very short sessions'],
    ['Total bytes B', 'Forward + backward bytes', 'Volume anomalies, exfiltration'],
    ['Total packets P', 'Forward + backward packets', 'Floods, scans'],
    ['Byte ratio r~B~', 'Share of bytes sent by the initiator', 'Upload-heavy (exfiltration) or download-heavy flows'],
    ['Packet ratio r~P~', 'Share of packets sent by the initiator', 'Unanswered probes (scans)'],
    ['Packets per second', 'P / max(D, 0.001)', 'Behavioural fingerprint, packet-rate deviation'],
    ['Peers and ports', 'Responder address and port per device', 'New destinations, new ports, containment profiles'],
    ['Protocol metadata', 'DNS names, TLS JA3/JA4/SNI, HTTP JA4H, SMB/Kerberos/LDAP operations, OT function codes', 'Protocol-specific detectors'],
  ], [0.22, 0.43, 0.35]),
  H2('3.6', 'DETECTION LAYER'),
  P('Several independent detectors examine each flow. Using several is deliberate: each catches different behaviour, and agreement between independent detectors raises confidence. Table 3.2 lists the detectors.'),
  ...table('3.2', 'Detectors and the Questions They Answer', ['Detector', 'Question answered', 'Method', 'MITRE'], [
    ['Adaptive baseline + Z-score', 'Is this flow unusually large, long or fast for this device and protocol?', 'Rolling mean/std over last 500 flows; |z| > 3', '–'],
    ['Isolation Forest', 'Is this flow easy to separate from all others?', '100 random trees, contamination 0.02', '–'],
    ['Autoencoder', 'Can a network trained on normal flows rebuild this one?', 'MLP 16-6-16, reconstruction error vs 99.5th percentile', 'T1205'],
    ['Behavioural fingerprint', 'Is the device using new peers/ports or drifting from its long-term profile?', 'Per-device profile, relative deviation > 0.5', '–'],
    ['Port scan / host sweep', 'Many ports on one host, or one port on many hosts?', '≥ 20 ports / ≥ 15 hosts in 60 s', 'T1046 / T1018'],
    ['Brute force', 'Repeated short sessions to an authentication service?', '≥ 10 short sessions in 120 s, gap and jitter tests', 'T1110'],
    ['Beaconing / session rhythm', 'Regular or constant-size check-ins to one destination?', 'Coefficient of variation of gaps and sizes', 'T1071'],
    ['Exfiltration', 'Large one-way upload to a new external host?', '≥ 5 MB out and ≥ 10× more out than in', 'T1048'],
    ['DNS tunnelling / DGA', 'High-entropy subdomains, random domains, NXDOMAIN bursts?', 'Shannon entropy, DGA score, NXDOMAIN ratio', 'T1071.004 / T1568.002'],
    ['Windows / AD, TLS, HTTP', 'Admin shares, Kerberoasting, LDAP enumeration, bad JA3/JA4, download cradles', 'Protocol metadata rules', 'T1021, T1558, T1087, T1105'],
    ['Industrial (OT)', 'New masters, writes, stop/restart commands on PLCs', 'Per-controller learned allow-lists', 'ATT&CK for ICS'],
    ['Threat intelligence', 'Is the address, domain or fingerprint on a trusted feed?', 'STIX 2.1 / TAXII 2.1 lookups', 'T1071'],
  ], [0.2, 0.33, 0.32, 0.15], 19),
  H3('3.6.1', 'Adaptive Baseline and Z-Score Test'),
  P('For every (initiator device, protocol) pair the system keeps the last N ≤ 500 values of duration, total bytes, total packets and byte ratio. Once at least 10 samples exist, the mean and standard deviation of each metric m are computed:'),
  eq("\\mu_m = \\frac{1}{N}\\sum_{i=1}^{N} x_{m,i},\\qquad \\sigma_m = \\sqrt{\\frac{1}{N}\\sum_{i=1}^{N}\\left(x_{m,i}-\\mu_m\\right)^2}"),
  P('After a warm-up of 50 flows per pair, each new value is converted to a Z-score, and every metric whose absolute Z-score exceeds 3 (beyond 99.7% of a normal distribution) counts as a trigger:'),
  eq("z_m = \\frac{x_m-\\mu_m}{\\sigma_m},\\qquad S_A=\\sum_{m}\\mathbf{1}\\left[\\,|z_m|>3\\,\\right],\\qquad c_A=\\min\\left(\\frac{S_A}{4},\\,1\\right)"),
  P('Here S~A~ ∈ {0,…,4} is the statistical anomaly score and c~A~ its confidence. The fusion stage additionally keeps a **seasonal baseline** per (protocol, hour of day, feature) updated with Welford\'s method [31], so that an explanation can say, for example, "total bytes is 6.2 standard deviations above the TCP baseline for this hour":'),
  eq("n_k = n_{k-1}+1,\\quad \\mu_k=\\mu_{k-1}+\\frac{x_k-\\mu_{k-1}}{n_k},\\quad M_k=M_{k-1}+(x_k-\\mu_{k-1})(x_k-\\mu_k)"),
  ...figure('fig3_8_zscore_risk.png', '3.5', 'Z-Score Anomaly Test and Risk Severity Bands', 6.0),
  H3('3.6.2', 'Isolation Forest'),
  P('The Isolation Forest [27] is trained on the four-dimensional vectors (D, B, P, r~B~) of stored normal flows (at least 100 samples) with 100 trees and an expected contamination of 2%. For a flow x, h(x) is its path length in a tree; the anomaly score over a sample of size n is:'),
  eq("s(x,n)=2^{-E[h(x)]\\,/\\,c(n)},\\qquad c(n)=2H(n-1)-\\frac{2(n-1)}{n}"),
  P('where H(i) ≈ ln(i) + 0.5772 is the harmonic number. Scores close to 1 indicate anomalies; the model outputs M = 1 for an anomaly and 0 otherwise. Because scikit-learn\'s per-sample `predict()` spends about 7 ms in dispatch overhead, the fitted forest is flattened into arrays and walked directly; the compiled scorer is verified against scikit-learn at load time (identical labels on 3,000 test flows) and falls back to scikit-learn on any mismatch. The model is loaded only from the Ed25519-signed registry.'),
  H3('3.6.3', 'Flow Autoencoder'),
  P('The autoencoder is a multi-layer perceptron with hidden layers of 16, 6 and 16 neurons trained to reproduce its input. Flow features are heavy-tailed, so they are transformed with log(1 + x) and standardised to x̃ before training on at least 200 normal flows. The reconstruction error of a flow with d features and the ratio to the threshold τ (the 99.5th percentile of training errors) are:'),
  eq("e=\\frac{1}{d}\\sum_{j=1}^{d}\\left(\\tilde{x}_j-\\hat{x}_j\\right)^2,\\qquad \\rho=\\frac{e}{\\tau_{99.5}}"),
  P('A finding is raised when ρ ≥ 1.5, with severity min(75, 45 + 10ρ) and a deliberately low prior probability of 0.5, so that the autoencoder alone never triggers automatic action. New versions are registered in *shadow* mode and can be trained across sites with federated averaging [17].'),
  H3('3.6.4', 'Behavioural Fingerprint and Drift'),
  P('For each device the fingerprint stores flow count, total bytes, duration and packets, protocol usage, and the sets of destinations and destination ports (at most 256 each). After 25 flows it reports a deviation when a flow goes to a new destination or port (once at least three are known) or when its packet rate deviates by more than 50% from the device average. After 100 flows the average bytes and duration are locked as a reference, and after 150 flows *drift* is reported when the long-term averages move by more than the threshold θ = 0.5:'),
  eq("\\delta=\\frac{|\\bar{x}_{current}-\\bar{x}_{reference}|}{\\bar{x}_{reference}},\\qquad \\mathrm{drift\\ if}\\ \\delta>\\theta=0.5"),
  H3('3.6.5', 'Attack-Specific Detectors'),
  P('The rule-based detectors operate on sliding windows per source and use cool-downs to avoid repeated alerts. The **beaconing** detector looks for at least 8 connections from one source to one destination with a period of at least 5 s and a coefficient of variation of the gaps Δt of at most 0.15; the **session-rhythm** detector catches implants that add random jitter to their timing by requiring near-constant session sizes instead (size CV ≤ 0.05 over at least 10 sessions):'),
  eq("CV=\\frac{\\sigma_{\\Delta t}}{\\mu_{\\Delta t}}\\leq 0.15\\ \\ \\mathrm{(beaconing)},\\qquad CV_{size}\\leq 0.05\\ \\ \\mathrm{(session\\ rhythm)}"),
  P('The **DNS** detector computes the Shannon entropy of query labels; tunnelling is reported when one parent domain receives at least 30 unique subdomains in 60 s, half of them long (≥ 40 characters) or high-entropy (H ≥ 3.5 bits). A DGA score in [0, 1] combines entropy, vowel ratio, digit share, consonant runs and length, and a DGA finding needs at least 10 random-looking names with an NXDOMAIN ratio of at least 0.5 [21]:'),
  eq("H(s)=-\\sum_{c} p_c\\,\\log_2 p_c,\\qquad DGA(\\ell)=0.45\\,\\min\\left(1,\\frac{H(\\ell)-2.8}{1.2}\\right)+v_\\ell+\\min(0.15,d_\\ell)+0.1\\,\\mathbf{1}_{run\\geq5}+0.1\\,\\mathbf{1}_{|\\ell|\\geq14}"),
  P('where v~ℓ~ is 0.3 if the vowel ratio is below 0.25 (0.15 below 0.32) and d~ℓ~ is the share of digits. The **port-scan** detector reports at least 20 distinct ports probed on one host within 60 s (severity min(95, 60 + n)); the **host-sweep** detector reports at least 15 internal hosts contacted on one port within 60 s. The **brute-force** detector counts short (≤ 5 s, ≤ 5,000 bytes) TCP sessions to authentication ports and reports at least 10 within 120 s when their median gap is very short or irregular, which separates password guessing from scheduled health checks. The **exfiltration** detector reports an external upload of at least 5 MB that is at least ten times larger than the download, with higher severity for destinations the device has never used.'),
  H2('3.7', 'RISK SCORING AND FUSION'),
  P('The engine first computes a flow-level risk from the statistical score S~A~, the Isolation Forest output M ∈ {0,1}, the drift flag F ∈ {0,1}, the fingerprint deviation score S~B~ ∈ {0,…,3} and a classification weight W~c~ for the flow\'s attack type (30 for possible exfiltration, 25 for a traffic flood, 20 for a long suspicious session, 15 for a possible port scan):'),
  eq("R_E=\\min\\left(100,\\ 15S_A+20M+25F+10S_B+W_c\\right)"),
  P('The fusion stage then combines R~E~ with the findings of the attack-specific detectors for the same source over the last 10 minutes. With k distinct finding kinds, the fused risk is the strongest signal plus a small bonus for each additional independent kind:'),
  eq("R=\\min\\left(100,\\ \\max\\left(R_E,\\ \\max_f\\ sev_f\\right)+5\\,\\max(0,\\,k-1)\\right)"),
  P('Each signal i has a calibrated probability p~i~ (the detector\'s prior precision, recalibrated by analyst feedback); the engine\'s own uncalibrated signal counts at half weight. The overall confidence uses the noisy-OR rule:'),
  eq("p_E=\\min\\left(0.95,\\ 0.5\\,c_A+\\frac{R_E}{400}\\right),\\qquad C=1-\\prod_{i}\\left(1-p_i\\right)"),
  P('A finding is **confirmed**, and therefore allowed to trigger automatic enforcement, only when C ≥ 0.8 **and** at least one of: two independent signal kinds, a finding repeated within the window, or one finding whose calibrated precision is at least 0.9. One odd flow therefore never blocks anything. Every fused result carries the lead MITRE ATT&CK technique, the evidence of each finding, and the three features furthest from the seasonal baseline. Table 3.3 gives the severity bands used throughout the system.'),
  ...table('3.3', 'Risk Severity Bands and Default Meaning', ['Risk score', 'Severity', 'Default meaning'], [
    ['0 – 24', 'Normal', 'Logged only'],
    ['25 – 49', 'Medium', 'Shown on the dashboard'],
    ['50 – 74', 'High', 'Alert raised; rate limit (≥ 65) if policy allows'],
    ['75 – 100', 'Critical', 'Alert; block (≥ 75) or quarantine (≥ 90) if policy allows, with operator approval'],
  ], [0.2, 0.2, 0.6]),
  H2('3.8', 'DEVICE TRUST SCORE'),
  P('Following the zero-trust principle [7], each device has a trust score T ∈ [0, 100] with human-readable reasons. It starts at 50, gains up to 20 points for a known identity (MAC address, vendor, hostname; −10 if no MAC was ever seen) and up to 20 for tenure (+2 per day), and loses points for alerts in the last 7 days. For each alert kind, only its strongest alert counts, decayed with a 24-hour half-life, and kinds marked as false positives by an analyst are ignored:'),
  eq("T=\\mathrm{clip}\\left(50+I+\\min(20,2d)-\\min\\left(80,\\ \\sum_{\\kappa}\\max_{a\\in\\kappa}30\\,\\frac{r_a}{100}\\,0.5^{\\Delta t_a/24h}\\right),\\ 0,\\ 100\\right)"),
  P('A quarantined or blocked device scores 0 and a contained one at most 30. Levels are *trusted* (T ≥ 70), *watch* (40 ≤ T < 70) and *untrusted* (T < 40). An untrusted device with a learned peer profile is recommended for **containment**; without one, quarantine is the fallback. Protected hosts are scored but never recommended for any response.'),
  H2('3.9', 'GRADUATED RESPONSE AND ENFORCEMENT'),
  P('The response engine maps the fused risk to a playbook step (Figure 3.6). The default playbook raises an alert from risk 50, rate-limits from 65 (10 min), blocks from 75 (1 h) and quarantines from 90 (24 h). A source with three or more detections within 10 minutes moves up one step. Steps at or above the approval threshold (risk 75 by default, for the first 30 days of a deployment) are queued for an Operator instead of being executed. Response tuning learns, per incident kind, the least disruptive response that actually ended earlier incidents, but never goes beyond what the playbook allows.'),
  ...figure('fig3_5_playbook.png', '3.6', 'Graduated Response Playbook and Safety Gates', 4.0, 5.2),
  P('Actions are applied as nftables (or iptables) rules for IPv4 and IPv6: **block**, **rate limit**, **contain** (only the device\'s learned peers and ports are allowed), **quarantine** (only DNS, DHCP and a notice page), OT micro-segmentation and, on managed switches, a quarantine VLAN. Several safety nets ensure that the appliance cannot break the network: dry run by default (`FIREWALL_DRY_RUN=1` records what would be done), monitor mode by default, automatically discovered protected hosts (gateway, DNS, DHCP, the appliance and management hosts), a time-to-live on every rule, a one-click rollback (about 100 ms), a rollback-guard timer that removes all rules if the service becomes unhealthy, and a fail-open watchdog that removes rules if the engine or API stops.'),
  H2('3.10', 'TWO-NODE ARCHITECTURE AND SECURE COMMUNICATION'),
  P('In the Standard profile the Pi sensor and the Jetson brain communicate over mutual TLS on port 9443 (Figure 3.7). A sensor enrols with a one-time token and receives a client certificate from the brain\'s private certificate authority. It streams flow features and health to the brain, which scores, fuses and decides. Commands back to the sensor are Ed25519-signed and carry a sequence number and an expiry, so a captured or replayed command is refused. If the brain is unreachable the sensor keeps basic detection running and buffers features to disk for replay; it never blocks traffic because of a lost link. An optional standby brain on PostgreSQL provides high availability.'),
  ...figure('fig3_6_twonode.png', '3.7', 'Sensor–Brain Communication Sequence', 5.6),
  P('The management plane is hardened: HTTPS with strict security headers, request rate limits, Argon2id password hashing, four roles (viewer, analyst, operator, admin) checked on every one of the 176 API endpoints, TOTP multi-factor authentication for operators and administrators, OpenID Connect, SAML 2.0 and LDAP/Active Directory single sign-on, scoped API tokens and a hash-chained audit log.'),
  H2('3.11', 'MODEL LIFECYCLE AND SUPPLY-CHAIN SECURITY'),
  P('Models are stored in a registry where each version is signed with Ed25519; devices hold only the public key, and a model whose signature does not verify is refused. New models progress through **shadow** (scored but never acted on), **canary** (used for a share of devices) and **active** stages, with one-click rollback (Figure 3.8). Analyst feedback (true or false positive) immediately recalibrates the detector\'s probability, adjusts the device\'s trust score and informs response tuning. Release packages are reproducible and signed with Sigstore/cosign [5], with SHA-256 checksums, build-provenance attestation and a CycloneDX SBOM; the stable and beta update channels are signed with a pinned Ed25519 key and installed with automatic health-checked rollback, following the principles of TUF [23].'),
  ...figure('fig3_7_lifecycle.png', '3.8', 'Signed Model Lifecycle (Shadow, Canary, Active)', 6.0),
  H2('3.12', 'PERFORMANCE EVALUATION METRICS'),
  P('Detection quality is measured per attack *instance* (one attack by one source) rather than per flow, because an analyst cares whether an attack was found and how quickly. An instance counts as detected when a finding of the matching class is raised for the attacking source after the attack started. With N~d~ detected instances out of N~a~, FP findings for sources that never attack, N~b~ benign flows, and t~s~, t~d~ the attack start and first detection times:'),
  eq("DR=\\frac{N_d}{N_a}\\times100,\\qquad FPR=\\frac{FP}{N_b}\\times100,\\qquad TTD=t_d-t_s"),
  ...table('3.4', 'Performance Evaluation Metrics', ['Metric', 'Purpose'], [
    ['Detection rate (DR)', 'Share of attack instances detected with the matching class'],
    ['False positives per benign flow (FPR)', 'How often benign traffic produces a finding'],
    ['Benign sources alerted', 'Share of benign hosts that raise at least one finding over a day (operator workload)'],
    ['Time to detect (TTD)', 'Delay between attack start and first matching finding'],
    ['Decision latency p50 / p99', 'Time to score one flow through all detectors and fusion (ms)'],
    ['Throughput', 'Packets per second captured and flows per second scored on the target hardware'],
    ['Memory under flood', 'Engine memory during a spoofed-source SYN flood (bounded vs unbounded)'],
    ['Automated test pass rate', 'Unit, integration, real-kernel and live tests passing'],
  ], [0.35, 0.65]),
  H2('3.13', 'IMPLEMENTATION'),
  P('The system is implemented in Python as a set of packages, each with its own tests, plus a React single-page console. Table 3.5 lists the main modules. The engine and API run as hardened systemd services; `sentinelctl` installs, upgrades, rolls back, backs up and restores the appliance. Ports used are 9000 (console and API), 9101 (engine metrics), 9443 (brain link) and 9444 (fleet server).'),
  ...table('3.5', 'Implementation Modules of the System', ['Package', 'Responsibility'], [
    ['capture/', 'AF_PACKET fast-path capture, Scapy deep inspection, overload detection'],
    ['flow/, features/', 'Bidirectional flow table with bounded size, flow feature extraction'],
    ['detection/', 'Adaptive baseline, anomaly engine, Isolation Forest (compiled), autoencoder, fingerprint, attack detectors, DNS, TLS, HTTP, lateral movement, OT, fusion, MITRE mapping, registry, federated learning'],
    ['enforcement/', 'Playbook, response tuning, policy as code, protected hosts, identity and OS fingerprinting, trust, segmentation, VLAN, watchdog'],
    ['core/', 'Engine orchestration, firewall back ends, authentication (local, OIDC, SAML, LDAP), audit, storage (SQLite/PostgreSQL), incidents, assistant'],
    ['brain/, sensor/, common/', 'Two-node link: PKI, enrolment, signed commands, offline buffering, high availability'],
    ['fleet/, intel/', 'Multi-site fleet server, rollouts, multi-tenancy; threat-intelligence feeds and sharing'],
    ['integrations/, reporting/', 'Syslog/CEF, webhooks, Slack/Teams/e-mail/Web Push, Jira/ServiceNow/TheHive, PDF reports, compliance evidence'],
    ['dashboard/, frontend/', 'FastAPI REST API and WebSocket stream; React console'],
    ['evaluation/', 'Dataset harness (synthetic, CIC-IDS2017, UNSW-NB15), PCAP evaluator, lab-capture generator'],
    ['packaging/, deploy/, ops/', 'sentinelctl, systemd units, Pi/Jetson/fleet deployment, signed update channels, backup'],
  ], [0.27, 0.73], 20),
];

// ---------------- Results ----------------
const ch4 = [
  ...chapter(4, 'TESTING AND RESULTS'),
  P('The system was tested at six levels: automated unit and integration tests, firewall enforcement against the real Linux kernel, static and dependency security scans, detection on a synthetic labelled network, detection on a public dataset and on a lab capture compared with Suricata, and throughput and resilience on the target hardware. The web console is shown at the end of the chapter.'),
  H2('4.1', 'TEST ENVIRONMENT'),
  P('All tests and measurements were run on a **Raspberry Pi 5 (8 GB)** with 64-bit Raspberry Pi OS and Python 3.13, the target hardware of the appliance, at software version 2.18.2. The automated test suite, the real-kernel enforcement suites, the security scans, the synthetic harness, the lab-capture replay and the throughput benchmark were run for this report on 3 November 2026. The CIC-IDS2017 results, the Suricata side of the lab comparison and the flood measurement come from the project\'s recorded evaluation reports of 31 October – 1 November 2026. The integrations were tested live against Keycloak 26 (OIDC, SAML), Elasticsearch 8.15, TheHive 5.4 and OpenLDAP 2.6 in Docker.'),
  ...table('4.1', 'Test Levels, Tools and Outcomes', ['Level', 'Tool / data', 'Outcome'], [
    ['Unit and integration tests', 'pytest, 1,084 tests', '1,076 passed, 8 skipped, 0 failed'],
    ['Real-kernel enforcement', '4 network-namespace suites, nftables, dry run off', '62 of 62 checks passed'],
    ['Static security analysis', 'Bandit 1.9.4, 21,652 lines of code', '0 high, 5 medium, 43 low findings'],
    ['Dependency vulnerabilities', 'pip-audit 2.10.0, 27 runtime requirements', 'No known vulnerabilities'],
    ['Web application scan', 'OWASP ZAP 2.17.0 baseline (recorded)', '0 high / medium / low; 3 informational'],
    ['Synthetic labelled network', 'Harness, seed 7, 78,334 events', '42 of 42 attacks, 0 false positives'],
    ['Public dataset', 'CIC-IDS2017, 4 days, 1.21 million flows', '3 of 3 attacks + 4 of 8 bots; FP 0.021–0.049% per flow'],
    ['Same-traffic comparison', 'Lab capture, 117,370 packets; Suricata 7 + ET Open', '9 of 11 vs 3 of 11, complementary'],
    ['Performance', 'benchmark_capture.py, SYN flood in a namespace', '~110,000 packets/s; 0.146 ms per flow; bounded memory'],
  ], [0.27, 0.38, 0.35], 20),
  H2('4.2', 'AUTOMATED TEST SUITE'),
  P('The test suite contains unit tests for every detector and module, integration tests of the API and engine, real-kernel enforcement tests and live integration tests. One test checks the required role of **every** API endpoint, so a new endpoint cannot be added without an access-control decision. Table 4.2 and Figure 4.1 summarise the run: 1,084 tests were collected, 1,076 passed, 8 were skipped (tests that need Docker or a live identity provider) and none failed, in 9 min 30 s.'),
  ...table('4.2', 'Automated Test Suite Results by Area', ['Area', 'Tests', 'What is verified'], [
    ['API role enforcement', '511', 'Every endpoint requires the correct role; unauthenticated and lower roles are refused'],
    ['Authentication and web security', '140', 'Passwords, MFA, API tokens, SSO (OIDC/SAML), LDAP, rate limits, HTTPS, security headers, setup'],
    ['Detection and models', '126', 'Detection quality, OT, lateral movement, HTTP/TLS, fingerprinting, guided tuning, model registry and signing, federated learning, PCAP replay'],
    ['Enforcement and response', '124', 'Playbook, firewall back ends, trust, segmentation, tuning, VLAN, flood safety, incidents'],
    ['Integrations and operations', '110', 'SIEM, audit chain, events, assistant safety, notifications, compliance, ticketing, extensions, Zeek'],
    ['Two-node, fleet and updates', '73', 'Brain link, HA, upgrades, fleet, tenants, sharing, signed channels, VEX'],
    ['**Total**', '**1,084**', '**1,076 passed, 8 skipped, 0 failed**'],
  ], [0.3, 0.1, 0.6], 20),
  ...figure('fig4_1_tests.png', '4.1', 'Automated Test Results by Area', 6.0),
  H2('4.3', 'REAL-KERNEL ENFORCEMENT TESTS'),
  P('Unit tests cannot prove that a firewall rule really stops a packet, so four suites run the real enforcement code with `FIREWALL_DRY_RUN=0` inside throw-away Linux network namespaces connected by virtual Ethernet links, send real traffic (ping, TCP connections, DNS, Modbus) and check what the kernel lets through. Nothing outside the namespaces is touched, and the namespaces are deleted afterwards. All 62 checks passed (Figure 4.2). Table 4.3 lists representative checks. Rolling back all rules took 353 ms against a limit of 2,000 ms, and every suite verified that no SentinelEdgeAI table was left in the kernel afterwards.'),
  ...figure('fig4_9_netns.png', '4.2', 'Real-Kernel Enforcement Checks per Suite', 6.0),
  ...table('4.3', 'Representative Real-Kernel Enforcement Checks (All Passed)', ['Suite', 'Check', 'Result'], [
    ['IPv4 enforcement', 'Blocked client cannot ping or reach tcp/22; rollback restores ping', 'ok (rollback 353 ms)'],
    ['IPv4 enforcement', 'Quarantined client cannot reach tcp/22 but still reaches the console tcp/9000 and DNS udp/53', 'ok'],
    ['IPv4 enforcement', '300 pings at 200/s under a rate limit: only 91 answered; slow traffic still flows', 'ok'],
    ['IPv4 enforcement', 'The appliance refuses to block its own address (protected host)', 'ok'],
    ['IPv4 enforcement', 'Inline bridge: blocked device and quarantined MAC cannot cross; unblock and rollback restore traffic', 'ok'],
    ['Containment', 'Contained device reaches only its learned peer tcp/80, not tcp/22 or other hosts; replies to others still pass', 'ok'],
    ['Containment', 'A device without a learned profile is refused containment', 'ok'],
    ['IPv6', 'Containment and quarantine work for IPv6 while neighbour discovery still passes', 'ok'],
    ['IPv6 / OT', 'Only the allowed master reaches the PLC\'s Modbus port; the drop counter records the refused connection', 'ok'],
    ['OT segmentation', 'Rogue host cannot reach PLC tcp/502; an Admin exception allows it; rollback removes segmentation', 'ok'],
  ], [0.18, 0.62, 0.2], 19),
  H2('4.4', 'SECURITY SCANS'),
  P('Because the appliance is itself a security target, three scans were run (Table 4.4). Bandit static analysis of the 21,652 lines of application code found no high-severity issues. Of the five medium findings, two are HTTP calls without an explicit timeout in the optional assistant client, two are sockets bound to all interfaces in the passive identity listener (which must listen for DHCP broadcasts), and one is a dynamically built SQL query in the fleet store. These are recorded as review items. The 43 low findings are mostly deliberate `try/except: pass` blocks around optional metrics and notifications. pip-audit found no known vulnerability in the 27 runtime requirements or their dependencies, and the recorded OWASP ZAP baseline scan of the HTTPS console reported no high, medium or low alerts.'),
  ...table('4.4', 'Security Scan Results', ['Scan', 'Scope', 'High', 'Medium', 'Low / Info'], [
    ['Bandit 1.9.4 (static analysis)', '21,652 lines of Python', '0', '5', '43 low'],
    ['pip-audit 2.10.0 (dependency CVEs)', '27 runtime requirements and their dependencies', '0', '0', '0'],
    ['OWASP ZAP 2.17.0 baseline (recorded)', 'HTTPS console and API on port 9000', '0', '0', '0 low, 3 info'],
  ], [0.34, 0.3, 0.1, 0.12, 0.14], 20),
  H2('4.5', 'SYNTHETIC LABELLED NETWORK'),
  P('The evaluation harness replays a labelled synthetic network (seed 7) with 78,334 events, of which 73,023 are benign, from six benign sources and 42 attack instances in seven classes. All 42 attacks were detected and no benign source raised a finding; decision latency was 0.049 ms (p50) and 0.416 ms (p99) per event. Figure 4.3 shows the median time to detect per class. This set is a regression test for the detectors rather than evidence of real-world accuracy, which is the purpose of the CIC-IDS2017 and lab comparisons below.'),
  ...table('4.5', 'Synthetic Network Results (Seed 7)', ['Attack class', 'Instances', 'Detected', 'Median time to detect'], [
    ['Exfiltration', '6', '6', '0.0 s'], ['Port scan', '6', '6', '2.4 s'], ['Host sweep', '6', '6', '4.3 s'], ['DNS tunnelling', '6', '6', '5.7 s'],
    ['DGA', '6', '6', '24.2 s'], ['Brute force', '6', '6', '29.2 s'], ['Beaconing', '6', '6', '836.8 s'], ['**Total**', '**42**', '**42 (100%)**', 'FPR 0.0% on 73,023 benign events'],
  ], [0.3, 0.17, 0.2, 0.33]),
  ...figure('fig4_2_synthetic.png', '4.3', 'Median Time to Detect per Attack Class (Synthetic Network)', 5.6),
  H2('4.6', 'CIC-IDS2017 PUBLIC DATASET'),
  P('Four capture days of CIC-IDS2017 [12] whose attacks the flow detectors are designed to cover were replayed through the detectors with the *TrafficLabelling* flow files (which keep IP addresses and timestamps). Table 4.6 and Figure 4.4 show the results. Brute force, the port scan and the infiltration were detected; four of eight Ares bots were detected by the beaconing detector. False positives were 0.021–0.049% per benign flow; per source, 0.3–1.6% of benign hosts raised at least one finding over a whole day, mostly low-severity new-device and single-signal findings that do not pass the confirmation rule for automatic response.'),
  ...table('4.6', 'CIC-IDS2017 Results', ['Day (attack)', 'Flows', 'Detected', 'Time to detect', 'FP per benign flow', 'Benign sources alerted'], [
    ['Tuesday (FTP/SSH-Patator → brute force)', '445,909', '1/1', '114 s', '0.041%', '114 / 7,191 (1.6%)'],
    ['Friday PM (PortScan → port scan)', '286,467', '1/1', '< 1 min after scan start*', '0.024%', '17 / 3,666 (0.5%)'],
    ['Thursday PM (Infiltration → compromised host)', '288,602', '1/1', '846 s', '0.049%', '28 / 5,100 (0.5%)'],
    ['Friday AM (Bot Ares → beaconing)', '191,033', '4/8 hosts', 'median 67 min', '0.021%', '14 / 4,456 (0.3%)'],
  ], [0.3, 0.12, 0.11, 0.17, 0.13, 0.17], 19),
  P('*CIC labels an ordinary port-80 flow from the attacker as "PortScan" at 13:05, which sets the attack start in the harness (it reports 6,337 s); the actual scan of about 1,000 ports begins at 14:50 and the first finding is at 14:50:42. This is an instance of the labelling issues described by Engelen et al. [6]. The CSV timestamps also have only minute resolution, which especially hurts beaconing, whose detection depends on sub-minute regularity, and is the main reason only four of eight bots were found; on live traffic the engine uses exact packet times. DoS/DDoS and web attacks in the other days need volume rate limits or payload signatures and were not scored.', { size: 22 }),
  ...figure('fig4_3_cicids.png', '4.4', 'CIC-IDS2017 Detection, False-Positive Rate and Benign Hosts Alerted', 6.0),
  ...figure('fig4_4_ttd.png', '4.5', 'Time to Detect on CIC-IDS2017 (log scale)', 5.4),
  ...figure('fig4_8_latency.png', '4.6', 'Per-Flow Decision Latency on CIC-IDS2017 (Raspberry Pi 5)', 5.4),
  H2('4.7', 'COMPARISON WITH SURICATA ON THE SAME TRAFFIC'),
  P('To compare behaviour-based detection with signature-based detection on identical traffic, a reproducible two-hour lab capture (117,370 packets, seed 11) was generated packet by packet with real TCP handshakes, sequence numbers and checksums, TLS ClientHellos, DNS, HTTP and Kerberos. It contains five office machines browsing over TLS 1.3, resolving names and using a file server, plus eleven attacks. SentinelEdgeAI replayed the capture through the same flow table and per-packet dispatch as the live engine; Suricata 7.0.17 read the same file with 53,307 Emerging Threats Open rules enabled (default configuration).'),
  P('For this report the capture was regenerated from the same seed and replayed again through SentinelEdgeAI on 3 November 2026. The re-run reproduced the recorded result exactly: the same nine attacks were detected with the same detection times, and no benign machine was alerted (Figure 4.8). The Suricata column is from the recorded run, because the Suricata installed on the test Pi (7.0.10) has no ruleset loaded.'),
  ...table('4.7', 'Lab Capture: SentinelEdgeAI vs Suricata 7 + ET Open', ['Attack', 'SentinelEdgeAI', 'Suricata + ET Open'], [
    ['Port scan (400 ports)', 'Detected, 1 s', '–'], ['Host sweep (port 445 on 100 hosts)', 'Detected, 3 s', '–'],
    ['SSH password guessing (60 sessions)', 'Detected, 20 s', '–'], ['HTTPS beaconing every 60 s (1% jitter)', 'Detected, 7 min', '–'],
    ['Jittered check-ins, constant size (±50% timing)', 'Detected, 10 min', '–'], ['DNS tunnelling (150 TXT queries)', 'Detected, 15 s', '–'],
    ['Kerberoasting (40 service tickets in 30 s)', 'Detected, 22 s', '–'], ['8 MB upload to a new internet host', 'Detected, 4 s', '–'],
    ['PowerShell download over plain HTTP', 'Detected, at once', 'Detected, at once (3 rules)'], ['Log4Shell attempt from the internet', '–', 'Detected, at once (4 rules)'],
    ['SQL injection (sqlmap)', '–', 'Detected, at once (2 rules)'], ['**Total / benign machines alerted**', '**9 / 11, 0 benign**', '**3 / 11, 0 benign**'],
  ], [0.46, 0.27, 0.27], 20),
  ...figure('fig4_5_lab_vs_suricata.png', '4.7', 'Detection Matrix: SentinelEdgeAI vs Suricata on the Lab Capture', 5.6),
  ...figure('fig4_10_lab_ttd.png', '4.8', 'Time to Detect per Attack in the Lab-Capture Re-run', 5.6),
  P('The two systems are complementary: SentinelEdgeAI finds behaviour (scans, guessing, beaconing, tunnelling, bursts, exfiltration) without signatures, while Suricata finds known-bad payloads (exploits, attack tools) that behaviour alone does not reveal. Because the capture was written by the same project as the detectors, it shows *what each system is built to see*, not accuracy on a real network. Suricata\'s output can therefore be fed into SentinelEdgeAI as an additional detector.'),
  H2('4.8', 'SAMPLE ALERTS AND EXPLANATIONS'),
  P('Every finding carries a risk severity, a calibrated prior probability, a MITRE ATT&CK technique and a plain-language explanation built from its evidence. Table 4.8 lists the ten findings the engine produced in the lab-capture re-run, exactly as generated (addresses are the lab\'s own private and documentation ranges). An operator can see what happened and why it matters without reading packet captures.'),
  ...table('4.8', 'Findings Generated in the Lab-Capture Re-run', ['Finding', 'Sev.', 'Prob.', 'ATT&CK', 'Explanation generated by the engine'], [
    ['port_scan', '80', '0.95', 'T1046', '20 distinct ports probed on 10.0.0.5 within 60s'],
    ['host_sweep', '70', '0.90', 'T1018', '15 hosts contacted on port 445 within 60s'],
    ['brute_force', '75', '0.90', 'T1110', '10 short sessions to 10.0.0.5:22 within 120s'],
    ['lateral_fanout', '70', '0.65', 'T1021', '10.0.0.67 reached 5 hosts it had never used SMB on within 10 minutes'],
    ['kerberos_burst', '70', '0.60', 'T1558.003', '10.0.0.73 requested 30 service tickets within a minute (Kerberoasting pattern)'],
    ['dns_tunnel', '85', '0.90', 'T1071.004', '30 unique high-entropy subdomains of tunnel-example.net in 60s (average 52 characters)'],
    ['beaconing', '80', '0.80', 'T1071', '8 connections to 45.77.10.20:443 every 60s (jitter 2%)'],
    ['session_rhythm', '70', '0.60', 'T1071.001', '10 encrypted sessions to 45.77.10.21:443 each sent ~1478 and received ~2870 bytes (size variation 0.0%) at irregular intervals (jitter 28%, mean 60s)'],
    ['http_lolbin', '60', '0.45', 'T1105', 'PowerShell on 10.0.0.72 fetched from internet host 45.77.10.30 over plain HTTP (a common way to download malware)'],
    ['exfiltration', '85', '0.85', 'T1048', '8.3 MB sent to new external host 45.77.10.40 (27x more than received)'],
  ], [0.16, 0.07, 0.08, 0.13, 0.56], 18),
  H2('4.9', 'THROUGHPUT AND LATENCY ON THE RASPBERRY PI 5'),
  P('Throughput was measured with `scripts/benchmark_capture.py` on synthetic mixed traffic (85% TCP/443, 12% UDP, 3% DNS). Replacing Scapy with the AF_PACKET fast path, compiling the Isolation Forest and throttling the timeout scan raised the effective capture rate from about 4,900 to about 121,000 packets per second and the full per-flow decision rate from 124 to 3,843 flows per second (Table 4.9, Figure 4.9).'),
  P('The benchmark was run again for this report on version 2.18.2, twice, on an otherwise idle Pi (Table 4.9, last column, and Figure 4.10). The effective capture rate was about 110,000 packets per second, close to the recorded value. Per-flow decisions were faster than recorded: about 6,850 flows per second, or 0.146 ms per flow. A Pi 5 sensor therefore keeps up with roughly 0.5–1 Gb/s of typical traffic. A first run taken while the lab-capture replay was still using the CPU gave 93,781 packets/s and 0.354 ms per flow, which shows that measurements must be taken on an idle device.'),
  ...table('4.9', 'Throughput on the Raspberry Pi 5: Before Optimisation, Recorded and Re-run', ['Stage', 'Before', 'Recorded (v2.9)', 'Re-run (v2.18.2)'], [
    ['Frame parsing (Scapy)', '4,869 packets/s', '–', '4,525 packets/s'],
    ['Frame parsing (AF_PACKET fast path)', '–', '511,768 packets/s', '425,870 packets/s'],
    ['Effective capture on mixed traffic', '~4,900 packets/s', '~121,000 packets/s', '~109,570 packets/s'],
    ['Flow-table updates', '–', '573,268 packets/s', '412,782 packets/s'],
    ['Full decision per flow (features + baselines + Isolation Forest + detectors + fusion)', '124 flows/s (8 ms)', '3,843 flows/s (0.26 ms)', '6,845 flows/s (0.146 ms)'],
  ], [0.4, 0.18, 0.21, 0.21], 19),
  ...figure('fig4_6_perf.png', '4.9', 'Capture Rate and Per-Flow Decision Rate Before and After Optimisation', 6.0),
  ...figure('fig4_11_bench_rerun.png', '4.10', 'Recorded and Re-run Benchmark Results', 6.0),
  H2('4.10', 'RESILIENCE UNDER A FLOOD'),
  P('A spoofed-source TCP SYN flood was sent from a second network namespace into the real engine (AF_PACKET capture, firewall in dry run), every packet a new flow. Before the flood-safety work (v2.9.1) engine memory grew from 246 MB to 1,218 MB within 40 s and was still rising; after it (v2.9.2), at 322,000 packets per second, memory rose from 244 MB to about 460 MB after 180 s and levelled off, the flow table stayed at its 100,000-flow cap with 18.5 million flows evicted, and the operator received a single "capture overloaded" alert (Figure 4.11).'),
  ...figure('fig4_7_flood.png', '4.11', 'Engine Memory under a Spoofed-Source SYN Flood', 5.6),
  H2('4.11', 'WEB CONSOLE'),
  P('Figures 4.12 to 4.21 show the web console of an isolated copy of the appliance running in dry-run mode. The alerts on these screens are demonstration alerts stored in the repository (documentation-range addresses 192.0.2.55 and 198.51.100.10), not traffic from a real network. On first sign-in the setup wizard (Figures 4.12 and 4.13) guides the administrator through five steps: network role, placement (passive mirror port or inline bridge), capture interface, response mode (monitor, alert or auto-block) and a review. The review shows that enforcement stays in dry run until an administrator turns it on.'),
  ...figure('s_wizard.png', '4.12', 'Setup Wizard, Step 1: Network Role (Standalone, Sensor or Brain)', 4.2),
  ...figure('s_wizard_steps.png', '4.13', 'Setup Wizard, Steps 2–5: Placement, Capture Interface, Response Mode and Review', 6.0),
  P('The main view (Figure 4.14) shows counters for flows, devices, alerts, blocked addresses, mean time to detect and peak risk; a live network map coloured by risk; the live alert log with severity filters; and the latest MITRE ATT&CK mappings. Selecting a host (Figure 4.15) opens its risk gauge, behaviour summary, MITRE techniques and asset context.'),
  ...figure('s_main.png', '4.14', 'Main Console: Counters, Network Topology, Live Alert Log and MITRE ATT&CK', 6.0),
  ...figure('s_alert.png', '4.15', 'Host Detail Panel with Risk Gauge, Behaviour Summary and MITRE Technique', 6.0),
  P('The Operations view gathers everything an operator acts on: response tuning, actions waiting for approval and active restrictions (Figure 4.16), and the response policy and playbook as code, which is checked before it is applied (Figure 4.17). Related alerts are grouped into incidents with their status (Figure 4.18). Every sign-in, account change and response action is written to a hash-chained audit log, and the console verifies the chain ("Chain intact: 19 entries verified", Figure 4.19).'),
  ...figure('s_operations.png', '4.16', 'Operations View: Response Tuning, Approvals and Active Restrictions', 6.0),
  ...figure('s_ops_policy_crop.png', '4.17', 'Response Policy and Graduated Playbook Edited as Code', 5.6),
  ...figure('s_incidents_crop.png', '4.18', 'Incidents: Related Alerts Grouped with Severity, Count and Status', 5.6),
  ...figure('s_audit_crop.png', '4.19', 'Hash-Chained Audit Log with Integrity Verification', 5.6),
  P('The Compliance tab (Figure 4.20) evaluates live which ISO/IEC 27001, IEC 62443 and NIS2 controls the appliance can evidence, and exports a PDF. On this demonstration copy several controls show as gaps for real reasons: two-step sign-in had been switched off to automate the screenshots, no backup had been recorded and no threat-intelligence feed was configured. On a configured appliance these controls turn to met. User management (Figure 4.21) supports four roles, temporary passwords, API tokens and single sign-on with OpenID Connect and SAML 2.0.'),
  ...figure('s_ops_compliance_crop.png', '4.20', 'Live Compliance Evidence for ISO/IEC 27001, IEC 62443 and NIS2', 5.6),
  ...figure('s_users_crop.png', '4.21', 'User Management: Roles, API Tokens and Single Sign-On', 5.6),
  H2('4.12', 'DISCUSSION'),
  P('The results show that a set of narrow, explainable detectors combined by risk fusion detects the network-visible stages of an attack — reconnaissance, credential attacks, command and control and exfiltration — on public data and on a lab capture, with few false positives per flow and sub-millisecond decisions on a Raspberry Pi 5. The lab-capture result was reproduced exactly when re-run. The comparison with Suricata confirms that behaviour-based and signature-based detection see different things and work best together. Response works on the real kernel: all 62 enforcement checks passed, including protected-host refusal, IPv6, containment, OT segmentation and a 353 ms rollback. The confirmation rule and per-source view are important. Although 0.3–1.6% of benign CIC-IDS2017 hosts raised at least one finding in a day, these were mostly single-signal, low-severity findings that would not trigger automatic response.'),
  P('The main limitations are: (i) the synthetic and lab sets were produced by the same project as the detectors; (ii) CIC-IDS2017 flow files have minute-resolution timestamps and known labelling errors, which understate beaconing detection; (iii) DoS and web exploits need volume limits or payload signatures; (iv) passive placement cannot stop traffic, and an inline bridge on the stock Pi kernel without connection tracking cannot cut existing connections during containment; (v) throughput is about 110,000–120,000 packets per second on a Pi 5; (vi) five medium Bandit findings remain to be reviewed; and (vii) field proof — an external penetration test, a 30-day multi-site beta, a 72-hour inline soak and validation of GPU models on real Jetson hardware — is still pending. These define the future work in Chapter 5.'),
];

const ch5 = [
  ...chapter(5, 'CONCLUSION AND FUTURE SCOPE'),
  H2('5.1', 'CONCLUSION'),
  P('This project presented SentinelEdgeAI, an offline network detection and response appliance for networks without a security team, built on a Raspberry Pi 5 sensor and an optional Jetson Orin Nano brain. The system captures packet headers, assembles bidirectional flows and analyses each flow with complementary detectors: per-device adaptive baselines with a Z-score test, an Isolation Forest, a reconstruction-error autoencoder, behavioural fingerprints with drift detection, and detectors for scans, brute force, beaconing, jittered check-ins, exfiltration, DNS tunnelling, DGAs, Active Directory abuse and industrial-protocol misuse. A fusion stage turns their outputs into a 0–100 risk score with a noisy-OR confidence, a MITRE ATT&CK technique and a plain-language explanation, and a confirmation rule ensures that single odd flows never trigger action. A per-device trust score and a graduated playbook — alert, rate limit, contain, block, quarantine — respond within strict safety gates: dry run by default, protected hosts, operator approval, rules that always expire, rollback and a fail-open watchdog.'),
  P('The system passed 1,076 of 1,084 automated tests (8 skipped, none failed) and all 62 real-kernel enforcement checks (rolling back every rule in 353 ms), detected all 42 attacks in the synthetic set with no false positives, detected brute force, the port scan and the infiltration in CIC-IDS2017 with 0.02–0.05% false positives per benign flow, and detected 9 of 11 attacks in a lab capture where Suricata with 53,307 ET Open rules detected 3 of 11, the two being complementary. On a Raspberry Pi 5 it captures about 110,000–121,000 packets per second, decides on a flow in 0.15–0.26 ms and keeps memory bounded under a 322,000 packet-per-second flood. Together with a hardened management plane, a two-node design with mutual TLS and signed commands, and a signed model and software supply chain, these results show that behaviour-based detection with safe automatic response is practical on inexpensive edge hardware.'),
  H2('5.2', 'FUTURE SCOPE'),
  B('**GPU models on the Jetson:** sequence models for multi-step attacks over time and graph models for lateral movement between devices, exported with TensorRT and validated on real Jetson hardware.'),
  B('**Field validation:** an external penetration test of the appliance, a 30-day beta at three to five sites, and a 72-hour inline soak with a hardware bypass NIC.'),
  B('**More datasets and real captures:** UNSW-NB15 and CIC-IoT2023 runs, a Suricata comparison on real CIC-IDS2017 PCAPs, and captures from real PLCs and Windows domains.'),
  B('**Learning-based response:** reinforcement learning or contextual bandits to refine the response policy from outcomes, always within the bounds of the playbook.'),
  B('**Probabilistic confidence:** calibrated per-site probabilities and uncertainty-aware models so that confidence reflects each network.'),
  B('**Productisation:** pre-built OS images, a hardened enclosure, IEC 62443-4 and CE/FCC certification, and live integration runs with Entra ID, Okta, Jira, ServiceNow and Splunk.'),
];

// ---------------- bibliography ----------------
const REFS = [
  'R. Flood, G. Engelen, D. Aspinall and L. Desmet, "Bad design smells in benchmark NIDS datasets," in Proc. IEEE European Symposium on Security and Privacy (EuroS&P), 2024.',
  'G. Apruzzese, P. Laskov and J. Schneider, "SoK: Pragmatic assessment of machine learning for network intrusion detection," in Proc. IEEE European Symposium on Security and Privacy (EuroS&P), 2023.',
  'E. C. P. Neto, S. Dadkhah, R. Ferreira, A. Zohourian, R. Lu and A. A. Ghorbani, "CICIoT2023: A real-time dataset and benchmark for large-scale attacks in IoT environment," Sensors, vol. 23, no. 13, Art. no. 5941, 2023.',
  'D. Arp, E. Quiring, F. Pendlebury, A. Warnecke, F. Pierazzi, C. Wressnegger, L. Cavallaro and K. Rieck, "Dos and don\'ts of machine learning in computer security," in Proc. 31st USENIX Security Symposium, 2022, pp. 3971–3988.',
  'Z. Newman, J. S. Meyers and S. Torres-Arias, "Sigstore: Software signing for everybody," in Proc. ACM SIGSAC Conf. on Computer and Communications Security (CCS), 2022, pp. 2353–2367.',
  'G. Engelen, V. Rimmer and W. Joosen, "Troubleshooting an intrusion detection dataset: the CICIDS2017 case study," in Proc. IEEE Security and Privacy Workshops (SPW), 2021, pp. 7–12.',
  'S. Rose, O. Borchert, S. Mitchell and S. Connelly, "Zero trust architecture," NIST Special Publication 800-207, National Institute of Standards and Technology, 2020.',
  'A. Khraisat, I. Gondal, P. Vamplew and J. Kamruzzaman, "Survey of intrusion detection systems: Techniques, datasets and challenges," Cybersecurity, vol. 2, Art. no. 20, 2019.',
  'R. Vinayakumar, M. Alazab, K. P. Soman, P. Poornachandran, A. Al-Nemrat and S. Venkatraman, "Deep learning approach for intelligent intrusion detection system," IEEE Access, vol. 7, pp. 41525–41550, 2019.',
  'M. Ring, S. Wunderlich, D. Scheuring, D. Landes and A. Hotho, "A survey of network-based intrusion detection data sets," Computers & Security, vol. 86, pp. 147–167, 2019.',
  'Y. Mirsky, T. Doitshman, Y. Elovici and A. Shabtai, "Kitsune: An ensemble of autoencoders for online network intrusion detection," in Proc. Network and Distributed System Security Symposium (NDSS), 2018.',
  'I. Sharafaldin, A. H. Lashkari and A. A. Ghorbani, "Toward generating a new intrusion detection dataset and intrusion traffic characterization," in Proc. 4th Int. Conf. on Information Systems Security and Privacy (ICISSP), 2018, pp. 108–116.',
  'N. Shone, T. N. Ngoc, V. D. Phai and Q. Shi, "A deep learning approach to network intrusion detection," IEEE Transactions on Emerging Topics in Computational Intelligence, vol. 2, no. 1, pp. 41–50, 2018.',
  'Y. Meidan, M. Bohadana, Y. Mathov, Y. Mirsky, A. Shabtai, D. Breitenbacher and Y. Elovici, "N-BaIoT—Network-based detection of IoT botnet attacks using deep autoencoders," IEEE Pervasive Computing, vol. 17, no. 3, pp. 12–22, 2018.',
  'B. E. Strom, A. Applebaum, D. P. Miller, K. C. Nickels, A. G. Pennington and C. B. Thomas, "MITRE ATT&CK: Design and philosophy," The MITRE Corporation, Technical Report MTR180475, 2018.',
  'M. Antonakakis et al., "Understanding the Mirai botnet," in Proc. 26th USENIX Security Symposium, 2017, pp. 1093–1110.',
  'B. McMahan, E. Moore, D. Ramage, S. Hampson and B. A. y Arcas, "Communication-efficient learning of deep networks from decentralized data," in Proc. 20th Int. Conf. on Artificial Intelligence and Statistics (AISTATS), 2017, pp. 1273–1282.',
  'A. L. Buczak and E. Guven, "A survey of data mining and machine learning methods for cyber security intrusion detection," IEEE Communications Surveys & Tutorials, vol. 18, no. 2, pp. 1153–1176, 2016.',
  'N. Moustafa and J. Slay, "UNSW-NB15: A comprehensive data set for network intrusion detection systems (UNSW-NB15 network data set)," in Proc. Military Communications and Information Systems Conference (MilCIS), 2015.',
  'R. Hofstede, P. Čeleda, B. Trammell, I. Drago, R. Sadre, A. Sperotto and A. Pras, "Flow monitoring explained: From packet capture to data analysis with NetFlow and IPFIX," IEEE Communications Surveys & Tutorials, vol. 16, no. 4, pp. 2037–2064, 2014.',
  'M. Antonakakis, R. Perdisci, Y. Nadji, N. Vasiloglou, S. Abu-Nimeh, W. Lee and D. Dagon, "From throw-away traffic to bots: Detecting the rise of DGA-based malware," in Proc. 21st USENIX Security Symposium, 2012, pp. 491–506.',
  'R. Sommer and V. Paxson, "Outside the closed world: On using machine learning for network intrusion detection," in Proc. IEEE Symposium on Security and Privacy, 2010, pp. 305–316.',
  'J. Samuel, N. Mathewson, J. Cappos and R. Dingledine, "Survivable key compromise in software update systems," in Proc. 17th ACM Conf. on Computer and Communications Security (CCS), 2010, pp. 61–72.',
  'P. García-Teodoro, J. Díaz-Verdejo, G. Maciá-Fernández and E. Vázquez, "Anomaly-based network intrusion detection: Techniques, systems and challenges," Computers & Security, vol. 28, no. 1–2, pp. 18–28, 2009.',
  'V. Chandola, A. Banerjee and V. Kumar, "Anomaly detection: A survey," ACM Computing Surveys, vol. 41, no. 3, Art. no. 15, 2009.',
  'M. Tavallaee, E. Bagheri, W. Lu and A. A. Ghorbani, "A detailed analysis of the KDD CUP 99 data set," in Proc. IEEE Symp. on Computational Intelligence for Security and Defense Applications (CISDA), 2009.',
  'F. T. Liu, K. M. Ting and Z.-H. Zhou, "Isolation forest," in Proc. 8th IEEE Int. Conf. on Data Mining (ICDM), 2008, pp. 413–422.',
  'K. Scarfone and P. Mell, "Guide to intrusion detection and prevention systems (IDPS)," NIST Special Publication 800-94, National Institute of Standards and Technology, 2007.',
  'M. Roesch, "Snort – Lightweight intrusion detection for networks," in Proc. 13th USENIX Conf. on System Administration (LISA \'99), Seattle, WA, 1999, pp. 229–238.',
  'V. Paxson, "Bro: A system for detecting network intruders in real-time," Computer Networks, vol. 31, no. 23–24, pp. 2435–2463, 1999.',
  'B. P. Welford, "Note on a method for calculating corrected sums of squares and products," Technometrics, vol. 4, no. 3, pp. 419–420, 1962.',
];
const biblio = [
  frontHead('BIBLIOGRAPHY', 'bib'),
  ...REFS.map((t, i) => new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { after: 100, line: 300 },
    indent: { left: 640, hanging: 640 }, tabStops: [{ type: TabStopType.LEFT, position: 640 }],
    children: [new TextRun({ text: `[${i + 1}]\t`, font: FONT, size: 22 }), new TextRun({ text: t, font: FONT, size: 22 })] })),
];

// ---------------- appendix ----------------
const appendix = [
  frontHead('APPENDIX A: SOURCE CODE', 'appA'),
  P('This appendix lists key parts of the implementation. The complete source code (about 60 Python packages and modules, the React console and 1,084 tests) is available in the project repository.'),
  H4('A.1 Per-Device Z-Score Anomaly Test (detection/anomaly_engine.py)'),
  ...code(`def analyze(self, features, initiator_ip, protocol):
    if self.baseline.count(initiator_ip, protocol) < self.warmup_flows:      # warm-up: 50 flows
        return {"score": 0, "triggers": [], "confidence": 0}
    base = self.baseline.get(initiator_ip, protocol)
    triggers, score = [], 0
    for metric in ("duration", "total_bytes", "total_packets", "byte_ratio"):
        z = self.z_score(features[metric], base[f"{metric}_mean"], base[f"{metric}_std"])
        if abs(z) > self.z_threshold:                                        # |z| > 3
            score += 1
            triggers.append({"metric": metric, "z_score": round(z, 2)})
    return {"score": score, "triggers": triggers, "confidence": round(min(score / 4, 1), 2)}`),
  H4('A.2 Beaconing Detector (detection/detectors.py, abridged)'),
  ...code(`gaps = [b - a for a, b in zip(times, times[1:])]
mean = sum(gaps) / len(gaps)
cv = statistics.pstdev(gaps) / mean                    # coefficient of variation
if len(times) >= self.min_events and mean >= self.min_period and cv <= self.max_cv:
    return [Finding('beaconing', src, 80, 0.8, 'T1071',
                    f'{len(times)} connections to {dst} every {mean:.0f}s (jitter {cv*100:.0f}%)',
                    {'target': dst, 'period_s': round(mean, 1), 'jitter': round(cv, 3)}, ts=ts)]`),
  H4('A.3 Risk Fusion and Confirmation (detection/fusion.py)'),
  ...code(`signals = []
if engine_risk:   # the engine's own confidence is not calibrated: count it at half weight
    signals.append(('engine', min(0.95, max(0.0, engine_confidence) * 0.5 + engine_risk / 400)))
for kind, fs in kinds.items():
    signals.append((kind, self.calibrate(kind, max(x.probability for x in fs))))
strongest = max([engine_risk] + [f.severity for f in findings])
risk = min(100, strongest + 5 * max(0, len(kinds) - 1))
confidence = 1 - math.prod(1 - p for _, p in signals) if signals else 0.0     # noisy-OR
independent = len({k for k, _ in signals})
repeated = any(len(fs) >= 2 for fs in kinds.values())
precise = any(self.calibrate(f.kind, f.probability) >= 0.9 for f in findings)
confirmed = confidence >= CONFIRM_CONFIDENCE and (independent >= 2 or repeated or precise)`),
  H4('A.4 Device Trust Score (enforcement/trust.py, abridged)'),
  ...code(`score = 50.0
score += 10 if device else -10                      # known MAC address
score += min(20.0, 2 * days_seen)                   # tenure
for a in recent_alerts:                             # last 7 days, false positives ignored
    weight = 30 * a['risk'] / 100 * 0.5 ** ((now - a['ts']) / HALF_LIFE)   # 24 h half-life
    per_kind[a['kind']] = max(per_kind.get(a['kind'], 0.0), weight)
score -= min(80.0, sum(per_kind.values()))
level = 'trusted' if score >= 70 else 'watch' if score >= 40 else 'untrusted'`),
  H4('A.5 Graduated Playbook Step Selection (enforcement/playbook.py)'),
  ...code(`DEFAULT_PLAYBOOK = {
    'steps': [{'action': 'alert', 'min_risk': 50},
              {'action': 'rate_limit', 'min_risk': 65, 'ttl': 600},
              {'action': 'block', 'min_risk': 75, 'ttl': 3600},
              {'action': 'quarantine', 'min_risk': 90, 'ttl': 86400}],
    'escalate_after': 3, 'window_seconds': 600,
    'approval': {'required_from_risk': 75, 'until': None}}

def _step_for(self, risk, recent):
    steps = sorted(self.config['steps'], key=lambda s: s['min_risk'])
    index = None
    for i, step in enumerate(steps):
        if risk >= step['min_risk']:
            index = i
    if index is None:
        return None
    if recent >= self.config.get('escalate_after', 3) and index + 1 < len(steps):
        index += 1                                  # a persistent source moves up one step
    return steps[index]`),
];

// =====================================================================
//              Assemble front lists (TOC / LOF / LOT / LOA)
// =====================================================================
// Pre-register front-matter entries in the reference order
const frontToc = [
  { key: 'cert', title: 'CERTIFICATE', level: 0 }, { key: 'decl', title: 'DECLARATION', level: 0 },
  { key: 'ack', title: 'ACKNOWLEDGEMENT', level: 0 }, { key: 'abs', title: 'ABSTRACT', level: 0 },
  { key: 'toc', title: 'TABLE OF CONTENTS', level: 0 }, { key: 'lof', title: 'LIST OF FIGURES', level: 0 },
  { key: 'lot', title: 'LIST OF TABLES', level: 0 }, { key: 'loa', title: 'LIST OF ABBREVIATIONS', level: 0 },
];
const allToc = [...frontToc, ...toc];

function listTable(headers, rows, fracs) {
  const widths = fracs.map(f => Math.round(f * TEXT_W));
  widths[widths.length - 1] = TEXT_W - widths.slice(0, -1).reduce((a, b) => a + b, 0);
  const nb = { style: BorderStyle.NONE, size: 0, color: 'FFFFFF' };
  const nbs = { top: nb, bottom: nb, left: nb, right: nb };
  const mk = (t, w, opts = {}) => new TableCell({ borders: nbs, width: { size: w, type: WidthType.DXA }, margins: { top: 30, bottom: 30, left: 60, right: 60 },
    children: [new Paragraph({ alignment: opts.align || AlignmentType.LEFT, spacing: { after: 0, line: 276 }, indent: opts.indent,
      children: [new TextRun({ text: t, font: FONT, size: 22, bold: !!opts.bold })] })] });
  return new Table({ width: { size: TEXT_W, type: WidthType.DXA }, columnWidths: widths, borders: { top: nb, bottom: nb, left: nb, right: nb, insideHorizontal: nb, insideVertical: nb },
    rows: [new TableRow({ tableHeader: true, children: headers.map((h, i) => mk(h, widths[i], { bold: true, align: i === headers.length - 1 ? AlignmentType.RIGHT : (i === 0 ? AlignmentType.LEFT : AlignmentType.CENTER) })) }),
      ...rows.map(rw => new TableRow({ cantSplit: true, children: rw.map((c, i) => mk(c.text ?? c, widths[i], { bold: c.bold, indent: c.indent, align: i === rw.length - 1 ? AlignmentType.RIGHT : AlignmentType.LEFT })) }))] });
}
const tocTable = listTable(['Title', 'Page No.'], allToc.map(e => [
  { text: e.title, bold: e.level === 0, indent: { left: e.level * 280 } }, pg(e.key)]), [0.86, 0.14]);
const lofTable = listTable(['Figure No.', 'Description', 'Page No.'], lof.map(e => [e.no, e.desc, pg(e.key)]), [0.15, 0.72, 0.13]);
const lotTable = listTable(['Table No.', 'Description', 'Page No.'], lot.map(e => [e.no, e.desc, pg(e.key)]), [0.15, 0.72, 0.13]);
const loaTable = table('', '', ['Abbreviation', 'Full Form'], abbrevs, [0.28, 0.72], 21).slice(1, 2);
lot.pop(); // the abbreviation table is not a numbered table

// =====================================================================
//                              DOCUMENT
// =====================================================================
const footer = (fmt) => new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER,
  children: [new TextRun({ children: [PageNumber.CURRENT], font: FONT, size: 22 })] })] });
const pageProps = (fmt, start) => ({
  page: { size: { width: 11906, height: 16838 }, margin: { top: 1440, bottom: 1440, left: 1800, right: 1440 },
    pageNumbers: start ? { start, formatType: fmt } : { formatType: fmt } },
});

const doc = new Document({
  creator: 'K. Vishwa', title: TITLE_CASE, description: 'Project Stage-1 report',
  styles: {
    default: { document: { run: { font: FONT, size: 24 } } },
    paragraphStyles: [
      { id: 'Heading1', name: 'Heading 1', basedOn: 'Normal', next: 'Normal', quickFormat: true,
        run: { font: FONT, size: 32, bold: true }, paragraph: { spacing: { before: 0, after: 240 }, keepNext: true, outlineLevel: 0 } },
      { id: 'Heading2', name: 'Heading 2', basedOn: 'Normal', next: 'Normal', quickFormat: true,
        run: { font: FONT, size: 28, bold: true }, paragraph: { spacing: { before: 240, after: 160 }, keepNext: true, outlineLevel: 1 } },
      { id: 'Heading3', name: 'Heading 3', basedOn: 'Normal', next: 'Normal', quickFormat: true,
        run: { font: FONT, size: 26, bold: true }, paragraph: { spacing: { before: 200, after: 120 }, keepNext: true, outlineLevel: 2 } },
    ],
  },
  numbering: { config: [
    { reference: 'bul', levels: [{ level: 0, format: LevelFormat.BULLET, text: '•', alignment: AlignmentType.LEFT,
      style: { paragraph: { indent: { left: 720, hanging: 360 } } } }, { level: 1, format: LevelFormat.BULLET, text: '◦', alignment: AlignmentType.LEFT,
      style: { paragraph: { indent: { left: 1080, hanging: 360 } } } }] },
    { reference: 'num', levels: [{ level: 0, format: LevelFormat.DECIMAL, text: '%1.', alignment: AlignmentType.LEFT,
      style: { paragraph: { indent: { left: 720, hanging: 360 } } } }] },
  ] },
  sections: [
    { properties: { ...pageProps(NumberFormat.DECIMAL) }, children: titlePage },
    { properties: { type: SectionType.NEXT_PAGE, ...pageProps(NumberFormat.LOWER_ROMAN, 1) }, footers: { default: footer() }, children: [
      ...certificate,
      frontHead('DECLARATION', 'decl', false), ...declaration,
      frontHead('ACKNOWLEDGEMENT', 'ack', false), ...ack,
      frontHead('ABSTRACT', 'abs', false), ...abstract,
      frontHead('TABLE OF CONTENTS', 'toc', false), tocTable,
      frontHead('LIST OF FIGURES', 'lof', false), lofTable,
      frontHead('LIST OF TABLES', 'lot', false), lotTable,
      frontHead('LIST OF ABBREVIATIONS', 'loa', false), ...loaTable,
    ] },
    { properties: { type: SectionType.NEXT_PAGE, ...pageProps(NumberFormat.DECIMAL, 1) }, footers: { default: footer() }, children: [
      ...ch1, ...ch2, ...ch3, ...ch4, ...ch5, ...biblio, ...appendix,
    ] },
  ],
});

// emit index of markers for the page-number pass
fs.writeFileSync(path.join(__dirname, 'eqs.json'), JSON.stringify(EQS));
fs.writeFileSync(path.join(__dirname, 'markers.json'), JSON.stringify({ toc: allToc, lof, lot }, null, 1));
Packer.toBuffer(doc).then(buf => {
  const out = path.join(__dirname, 'SentinelEdgeAI_Project_Stage1_Report.docx');
  fs.writeFileSync(out, buf);
  console.log('wrote', out, 'toc', allToc.length, 'figs', lof.length, 'tables', lot.length);
});
