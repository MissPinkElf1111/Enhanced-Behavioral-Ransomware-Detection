# Beyond RanSMAP: Enhanced Behavioral Ransomware Detection with Engineered Features and Score-Level Fusion

LaTeX source for the Group 1 final report (CSCI6806 Capstone Project,
Fairleigh Dickinson University). The paper presents Dual-Trace Behavioral
Anomaly Detection (DTBAD), a below-OS ransomware detector that models
storage and memory access traces with autoencoders and fuses their
anomaly scores.

## Authors
Obianuju Maryann Anaebo · Donghwan Jwa · Kashmin N. Wijayasekara · Junyi Yu

## Files
- `main.tex` — the paper (IEEE two-column conference format, `IEEEtran`).
- `references.bib` — bibliography database (IEEE style).
- `figures/` — figures (`image1.png` … `image8.png`).
- `main.pdf` — the compiled paper.

## How to compile

**Overleaf**
1. Upload this folder as a new project (New Project → Upload Project).
2. Set the compiler to **pdfLaTeX**. Overleaf runs the BibTeX pass automatically.

**Local (TeX Live / MacTeX)**
```
pdflatex main
bibtex main
pdflatex main
pdflatex main
```
