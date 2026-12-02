## Evaluation Figures

The evaluation figures are generated using Python and Matplotlib
from the original experimental results. The plotting script is
available in `scripts/generate_figures.py`.

### Dependencies

Install the required Python libraries:

```bash
pip install pandas numpy matplotlib
```

### Reproducing the Figures

Download the original experimental results ZIP archive and place
it in the repository root directory without extracting it.

Run the following command from the repository root:

```bash
python scripts/generate_figures.py "Final result-20261125T031023Z-1-001.zip"
```

The plotting script uses the following experimental output files:

- `performance/classification_metrics.csv`
- `external_evaluation/predictions/11_evaluation_metrics.csv`
- `external_evaluation/predictions/11_top_feature_drift.csv`
- `external_evaluation/11_detection_report.txt`

### Generated Figures

| Output File | Description |
| --- | --- |
| `figure_1.png` | Internal detection performance comparison |
| `figure_2.png` | Internal confusion matrices |
| `figure_3.png` | External detection performance comparison |
| `figure_4.png` | Original and Conservative DTBAD confusion matrices |
| `figure_5.png` | External feature drift analysis |
| `figure_6.png` | External anomaly scores and detection threshold |

The six figures are included in the final research report
to demonstrate internal detection performance, external
detection effectiveness, and cross-environment generalization.

All figures are exported at 300 DPI into the `scripts/`
directory. The final figures are included separately in the
LaTeX source directory.

The plotting script uses existing experimental results and
does not require model retraining.
