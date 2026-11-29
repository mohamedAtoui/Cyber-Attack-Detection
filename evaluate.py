"""Compare KNN with a majority baseline under random and grouped traffic splits."""

import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.dummy import DummyClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.model_selection import StratifiedGroupKFold, train_test_split
from sklearn.neighbors import KNeighborsClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from threadpoolctl import threadpool_limits

FEATURES = [
    "originp",
    "responp",
    "flow_duration",
    "fwd_pkts_tot",
    "bwd_pkts_tot",
    "fwd_data_pkts_tot",
    "bwd_data_pkts_tot",
    "fwd_pkts_per_sec",
    "bwd_pkts_per_sec",
    "flow_pkts_per_sec",
    "down_up_ratio",
    "fwd_header_size_tot",
    "bwd_header_size_tot",
    "flow_FIN_flag_count",
    "flow_SYN_flag_count",
    "flow_RST_flag_count",
    "fwd_pkts_payload.avg",
    "fwd_pkts_payload.std",
    "bwd_pkts_payload.avg",
    "bwd_pkts_payload.std",
    "fwd_iat.min",
    "fwd_iat.max",
    "bwd_iat.min",
    "bwd_iat.max",
    "payload_bytes_per_second",
    "fwd_subflow_pkts",
    "bwd_subflow_pkts",
    "active.std",
    "fwd_last_window_size",
]
LABELS = ["Background", "Benign", "Probing", "Bruteforce", "Bruteforce-XML", "XMRIGCC CryptoMiner"]


def prepare(frame, features=FEATURES):
    frame = frame.copy()
    if "traffic_category" not in frame and "attack_category" in frame:
        frame = frame.rename(columns={"attack_category": "traffic_category"})
    missing = set(features + ["traffic_category"]) - set(frame.columns)
    if missing:
        raise ValueError(f"Missing columns: {sorted(missing)}")
    # The pinned Zenodo 1.2.0 CSV spells this category 'Brutefoce'.
    y = frame.traffic_category.astype(str).replace({"Brutefoce": "Bruteforce"})
    if not set(y) <= set(LABELS):
        raise ValueError(f"Unrecognized traffic labels: {sorted(set(y) - set(LABELS))}")
    x = frame[features].apply(pd.to_numeric, errors="raise").replace([np.inf, -np.inf], np.nan)
    if x.isna().all().any():
        raise ValueError("A feature has no finite observations")
    return x, y


def split_indices(y, groups, seed=42):
    indices = np.arange(len(y))
    random_train, random_test = train_test_split(
        indices, test_size=0.2, random_state=seed, stratify=y
    )
    splits = {"stratified_random": (random_train, random_test)}
    count = min(5, pd.Series(groups).nunique())
    grouped = StratifiedGroupKFold(n_splits=count, shuffle=True, random_state=seed)
    for fold, (train, test) in enumerate(grouped.split(indices, y, groups), 1):
        splits[f"grouped_fold_{fold}"] = (train, test)
    return splits


def score(y, predicted):
    attack = ~np.isin(y, ["Background", "Benign"])
    predicted_attack = ~np.isin(predicted, ["Background", "Benign"])
    precision, recall, f1, _ = precision_recall_fscore_support(
        attack, predicted_attack, average="binary", zero_division=0
    )
    return {
        "samples": len(y),
        "accuracy": float(accuracy_score(y, predicted)),
        "class_counts": pd.Series(y).value_counts().to_dict(),
        "attack_samples": int(attack.sum()),
        "predicted_attacks": int(predicted_attack.sum()),
        "attack_precision": float(precision) if predicted_attack.sum() else None,
        "attack_recall": float(recall) if attack.sum() else None,
        "attack_f1": float(f1) if attack.sum() + predicted_attack.sum() else None,
        "class_metrics": classification_report(
            y, predicted, labels=LABELS, output_dict=True, zero_division=0
        ),
        "confusion_matrix": confusion_matrix(y, predicted, labels=LABELS).tolist(),
        "label_order": LABELS,
    }


@threadpool_limits.wrap(limits=1)
def evaluate(frame, *, features=FEATURES, group_column=None, neighbors=31, seed=42):
    x, y = prepare(frame, features)
    if group_column:
        groups = frame[group_column].astype(str)
        if frame[group_column].isna().any():
            raise ValueError("Grouping column contains missing values")
        group_definition = group_column
    elif {"originh", "responh"} <= set(frame.columns):
        groups = (
            frame[["originh", "responh"]]
            .astype(str)
            .apply(lambda row: "|".join(sorted(row)), axis=1)
        )
        group_definition = "unordered originh/responh host pair (ports excluded)"
    else:
        groups = pd.util.hash_pandas_object(x, index=False)
        group_definition = "identical selected feature vectors; does not isolate sessions or hosts"
    if pd.Series(groups).nunique() < 2:
        raise ValueError("Grouped evaluation needs at least two distinct groups")
    report, predictions = {}, []
    for split, (train, test) in split_indices(y, groups, seed).items():
        if not 0 < neighbors <= len(train):
            raise ValueError("neighbors must fit the smallest training partition")
        model = make_pipeline(
            SimpleImputer(strategy="median", keep_empty_features=True),
            StandardScaler(),
            KNeighborsClassifier(n_neighbors=neighbors, n_jobs=1),
        )
        model.fit(x.iloc[train], y.iloc[train])
        predicted = model.predict(x.iloc[test])
        baseline = (
            DummyClassifier(strategy="most_frequent")
            .fit(x.iloc[train], y.iloc[train])
            .predict(x.iloc[test])
        )
        report[split] = {
            "train_samples": len(train),
            "test_samples": len(test),
            "train_groups": len(set(groups.iloc[train])),
            "test_groups": len(set(groups.iloc[test])),
            "group_overlap": len(set(groups.iloc[train]) & set(groups.iloc[test])),
            "knn": score(y.iloc[test].to_numpy(), predicted),
            "majority": score(y.iloc[test].to_numpy(), baseline),
            "scaler_training_mean": model[1].mean_.tolist(),
        }
        predictions.extend(
            {
                "source_row": int(frame.index[row]),
                "split": split,
                "actual": actual,
                "knn": pred,
                "majority": base,
            }
            for row, actual, pred, base in zip(test, y.iloc[test], predicted, baseline, strict=True)
        )
    grouped_rows = pd.DataFrame(
        [row for row in predictions if row["split"].startswith("grouped_fold_")]
    )
    report["grouped_out_of_fold"] = {
        "test_samples": len(grouped_rows),
        "knn": score(grouped_rows.actual.to_numpy(), grouped_rows.knn.to_numpy()),
        "majority": score(grouped_rows.actual.to_numpy(), grouped_rows.majority.to_numpy()),
    }
    return {
        "config": {
            "seed": seed,
            "neighbors": neighbors,
            "features": features,
            "group_definition": group_definition,
        },
        "results": report,
    }, predictions


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    parser.add_argument("--group-column")
    parser.add_argument(
        "--max-rows", type=int, default=20000, help="Fixed seeded sample; 0 uses every row"
    )
    parser.add_argument("--neighbors", type=int, default=31)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output", type=Path, default=Path("outputs/evaluation"))
    args = parser.parse_args()
    if args.max_rows < 0:
        parser.error("--max-rows cannot be negative")
    frame = pd.read_csv(args.csv)
    total_rows = len(frame)
    if args.max_rows and total_rows > args.max_rows:
        frame = frame.sample(n=args.max_rows, random_state=args.seed).sort_index()
    report, predictions = evaluate(
        frame, group_column=args.group_column, neighbors=args.neighbors, seed=args.seed
    )
    report.update(
        {
            "dataset_rows": total_rows,
            "evaluated_rows": len(frame),
            "source_sha256": hashlib.sha256(args.csv.read_bytes()).hexdigest(),
            "sampling": "uniform without replacement; seed fixed before outcomes",
            "source_label_column": "traffic_category"
            if "traffic_category" in frame
            else "attack_category",
            "label_aliases": {"Brutefoce": "Bruteforce"},
            "undefined_aggregate_metrics": (
                "null when denominator is zero; per-class sklearn output uses zero_division=0"
            ),
        }
    )
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    pd.DataFrame(predictions).to_csv(args.output / "predictions.csv", index=False)
    print(
        json.dumps(
            {
                name: {
                    model: {
                        k: v
                        for k, v in values[model].items()
                        if k in ["samples", "accuracy", "attack_precision", "attack_recall"]
                    }
                    for model in ["knn", "majority"]
                }
                for name, values in report["results"].items()
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
