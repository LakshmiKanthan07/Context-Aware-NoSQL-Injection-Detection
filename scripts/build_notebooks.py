"""Create the three notebooks and execute them, so their outputs are real."""
from pathlib import Path

import nbformat as nbf
from nbclient import NotebookClient

ROOT = Path(__file__).resolve().parents[1]
SETUP = """import sys, json, collections
from pathlib import Path
ROOT = Path.cwd().parent
sys.path.insert(0, str(ROOT))
import pandas as pd
import matplotlib.pyplot as plt
pd.set_option("display.width", 160)
def results(name):
    return pd.read_csv(ROOT / "results" / "csv" / f"{name}.csv")"""

NOTEBOOKS = {
    "01_dataset_analysis": [
        ("md", "# Base corpus analysis\nReads the unchanged Zenodo file."),
        ("code", SETUP),
        ("code", "from src.data.corpus import load_corpus, annotate, statistics\nrows = load_corpus()\nstats = statistics(rows)\npd.Series({k: v for k, v in stats.items() if k != 'operator_counts'})"),
        ("code", "pd.Series(stats['operator_counts']).head(12).plot.barh(title='Operator occurrences').invert_yaxis()"),
        ("code", "lengths = pd.Series([len(r['text']) for r in rows])\nlengths.plot.hist(bins=30, title='Query length (characters)')"),
        ("md", "## Same structure, different labels"),
        ("code", "table = pd.DataFrame(annotate(rows))\nmixed = table.groupby('skeleton').filter(lambda g: g.label.nunique() > 1)\nmixed.groupby('skeleton').head(2)[['label', 'text']].head(12)"),
        ("code", "pd.crosstab(table.category, table.label)"),
    ],
    "02_feature_analysis": [
        ("md", "# Features on the context-enriched requests (synthetic)"),
        ("code", SETUP),
        ("code", "from src.evaluation.common import dataset_b, FEATURES\ndata = dataset_b()\nlen(data), len(FEATURES['payload']), len(FEATURES['context'])"),
        ("code", "pd.crosstab(data.endpoint, data.y)"),
        ("code", "pd.crosstab(data.attack_type, data.endpoint)"),
        ("md", "Mean feature value by class. A single feature separating the classes perfectly would signal leakage."),
        ("code", "means = data.X.groupby(data.y).mean().T\nmeans['gap'] = (means[1] - means[0]).abs()\nmeans.sort_values('gap', ascending=False).head(15).round(3)"),
        ("code", "from sklearn.metrics import roc_auc_score\nauc = {c: roc_auc_score(data.y, data.X[c]) for c in data.X.columns if data.X[c].nunique() > 1}\npd.Series({k: max(v, 1 - v) for k, v in auc.items()}).sort_values(ascending=False).head(10).round(3)"),
    ],
    "03_model_evaluation": [
        ("md", "# Results\nLoads the CSVs written by the experiments."),
        ("code", SETUP),
        ("code", "results('exp05_hybrid_comparison_summary')"),
        ("code", "results('exp03_payload_vs_context_significance').round(4)"),
        ("code", "results('exp07_augmentation_held_out_summary')"),
        ("code", "results('exp10_feature_ablation_summary')[['features', 'f1_mean', 'f1_std', 'fpr_mean']]"),
        ("code", "from IPython.display import Image, display\nfor name in ['exp03_f1', 'exp03_fpr', 'exp05_confusion_matrices', 'exp06_held_out_types']:\n    display(Image(filename=str(ROOT / 'results' / 'plots' / f'{name}.png')))"),
    ],
}


def main():
    folder = ROOT / "notebooks"
    folder.mkdir(exist_ok=True)
    for name, cells in NOTEBOOKS.items():
        notebook = nbf.v4.new_notebook()
        notebook.cells = [
            nbf.v4.new_markdown_cell(source) if kind == "md" else nbf.v4.new_code_cell(source)
            for kind, source in cells
        ]
        NotebookClient(notebook, timeout=300, resources={"metadata": {"path": str(folder)}}).execute()
        nbf.write(notebook, folder / f"{name}.ipynb")
        print("executed", name)


if __name__ == "__main__":
    main()
