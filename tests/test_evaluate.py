import numpy as np
import pandas as pd
import pytest

from evaluate import evaluate, prepare, score, split_indices


def test_group_split_keeps_related_rows_together():
    y = pd.Series(["Benign", "Probing"] * 30)
    groups = pd.Series(np.repeat(np.arange(20), 3))
    seen = []
    for name, (train, test) in split_indices(y, groups).items():
        if name.startswith("grouped_fold_"):
            assert not (set(groups.iloc[train]) & set(groups.iloc[test]))
            seen.extend(test.tolist())
    assert sorted(seen) == list(range(len(y)))


def test_majority_accuracy_does_not_hide_attack_failures():
    result = score(np.array(["Benign"] * 9 + ["Probing"]), np.array(["Benign"] * 10))
    assert result["accuracy"] == 0.9
    assert result["attack_recall"] == 0
    assert result["attack_samples"] == 1


def test_scaler_is_fitted_on_training_rows_only():
    frame = pd.DataFrame(
        {
            "feature": np.arange(80, dtype=float),
            "capture": np.repeat(np.arange(20), 4),
            "traffic_category": ["Benign", "Probing"] * 40,
        }
    )
    report, rows = evaluate(frame, features=["feature"], group_column="capture", neighbors=3)
    expected_train, test = split_indices(frame.traffic_category, frame.capture.astype(str))[
        "grouped_fold_1"
    ]
    assert report["results"]["grouped_fold_1"]["scaler_training_mean"] == [
        frame.iloc[expected_train].feature.mean()
    ]
    assert report["results"]["grouped_fold_1"]["group_overlap"] == 0
    assert len(rows) > 0


def test_unknown_labels_do_not_become_attacks_silently():
    with pytest.raises(ValueError, match="Unrecognized"):
        prepare(pd.DataFrame({"feature": [1], "traffic_category": ["typo"]}), ["feature"])


def test_pinned_source_column_and_spelling_are_explicitly_supported():
    _, y = prepare(pd.DataFrame({"feature": [1], "attack_category": ["Brutefoce"]}), ["feature"])
    assert y.tolist() == ["Bruteforce"]


def test_attack_recall_is_undefined_without_actual_attacks():
    assert score(np.array(["Benign"]), np.array(["Probing"]))["attack_recall"] is None
