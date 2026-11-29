# Learning traffic classification

An educational KNN baseline on HIKARI-2021. The lesson focuses on data leakage,
class imbalance and what changes when related traffic stays in the same split.

## Run

Use Python 3.11 or 3.12. Download `ALLFLOWMETER_HIKARI2021.csv` from the pinned
[HIKARI-2021 v1.2.0 release](https://zenodo.org/records/5111946) into `data/hikari.csv`.
The publisher's MD5 is `8c66391771297f40e8d3dd5228bcd273`.

```sh
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt pytest
python evaluate.py data/hikari.csv --max-rows 20000 --seed 42
python -m pytest -q
```

The command draws one fixed uniform sample, fits imputation/scaling inside each
training fold and compares KNN with the most frequent training category.
Use `--max-rows 0` for the full dataset; exact KNN can be expensive at that size.

## Evaluation

The report includes six-category precision/recall, confusion matrices, sample
counts and aggregate attack precision/recall. Random stratification is compared
with grouped cross-validation: an unordered source/destination host pair never
crosses a grouped fold. Supply `--group-column` for a capture/session identifier
when available. Without hosts, groups fall back to identical feature vectors.

[The recorded run](examples/hikari-2021/report.json) and
[per-row predictions](examples/hikari-2021/predictions.csv) preserve every fold.
| Split | Test rows / attack rows | KNN accuracy / attack recall | Majority accuracy / attack recall |
|---|---:|---:|---:|
| Stratified random | 4,000 / 243 | 72.55% / 16.46% | 63.03% / 0% |
| Grouped, out of fold | 20,000 / 1,215 | 54.95% / 1.15% | 63.03% / 0% |

KNN loses most attack recall with host-pair isolation. The table preserves that
failure rather than presenting random-split accuracy as deployment performance.
Host isolation changes the task and may leave some folds without an attack class;
aggregate results cover every sampled row once. It does not isolate all related
captures or prove performance on a different network. Undefined aggregate rates
are `null`; class tables include support and use scikit-learn's zero convention.

The source release calls the target `attack_category` and spells one class
`Brutefoce`; these aliases are handled explicitly. The older `traffic_category`
column is also supported. Unknown categories fail rather than becoming attacks.

## Files

- `evaluate.py`: preprocessing, split definitions and independent metric calculations.
- `notebooks/traffic_classification.ipynb`: short guided walkthrough.
- `tests/`: leakage, grouping, label and metric checks.

Data: Ferriyan, Thamrin, Takeda and Murai, HIKARI-2021, CC BY 4.0. This repository
is a reproducible classification exercise, rather than a deployed detector.
