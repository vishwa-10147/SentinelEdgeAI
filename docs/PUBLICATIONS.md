# Paper and project report

## Research paper

**SentinelEdgeAI: Explainable, Safety-Bounded Network Detection and Response on Low-Cost Edge Hardware**
Kokkireni Vishwa, Dr. P. Poornima. Dept. of Computer Science and Engineering, Mahatma Gandhi Institute of Technology (A), Hyderabad.

- [Paper (PDF)](paper/SentinelEdgeAI_IEEE.pdf) · [Word](paper/SentinelEdgeAI_IEEE.docx) · [LaTeX (Overleaf zip)](paper/SentinelEdgeAI_IEEE_overleaf.zip)
- Sources: [LaTeX and figures](paper/overleaf) · [generator](paper/source)

> SentinelEdgeAI is an offline NDR appliance that runs on a Raspberry Pi 5, optionally paired with an NVIDIA Jetson Orin Nano. It combines adaptive per-device baselines, an Isolation Forest, an autoencoder, behavioural fingerprints and behaviour rules into a 0–100 risk score with a MITRE ATT&CK technique and a plain-language explanation, then answers with time-limited, safety-bounded firewall rules. On CIC-IDS2017 it detects brute force, port scanning and infiltration with 0.021–0.049% false positives per benign flow. On a reproducible lab capture it detects 9 of 11 attacks, against 3 of 11 for Suricata 7 with 53,307 Emerging Threats rules. On a Raspberry Pi 5 it captures about 121,000 packets/s, decides on a flow in 0.26 ms and keeps memory bounded under a 322,000 packets/s SYN flood.

## Project report (Stage 1)

- [Report (PDF)](report/SentinelEdgeAI_Project_Stage1_Report.pdf) · [Word](report/SentinelEdgeAI_Project_Stage1_Report.docx)
- [Raw results](report/results): detection runs, lab ground truth, network-namespace enforcement tests and the Bandit scan behind the report's tables
- [Report sources](report/source): diagrams, chart scripts and the document generator

The measurements are explained in [Detection evaluation](EVALUATION.md) and [Performance](PERFORMANCE.md).
