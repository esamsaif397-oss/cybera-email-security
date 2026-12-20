import json
from pathlib import Path

from app.analyzer import analyze_email
from scripts.evaluate_advanced import evaluate_samples, load_dataset


DATASET_PATH = Path(__file__).parents[1] / "data" / "evaluation_emails.json"


def analyze_sample(sample):
    return analyze_email({
        "subject": sample["subject"],
        "sender_name": sample["sender_name"],
        "sender_email": sample["sender_email"],
        "body": sample["body"],
        "attachments": sample["attachments"],
    })


def test_phase_three_dataset_is_balanced_and_synthetic():
    payload = load_dataset(DATASET_PATH)
    samples = payload["samples"]
    assert len(samples) == 200
    assert len({sample["id"] for sample in samples}) == 200
    for label in ("safe", "phishing", "scam", "spoof"):
        assert sum(sample["label"] == label for sample in samples) == 50
    for language in ("ar", "en"):
        assert sum(sample["language"] == language for sample in samples) == 100
    assert payload["metadata"]["synthetic"] is True
    assert payload["metadata"]["real_user_data"] is False


def test_phase_three_malicious_samples_do_not_fall_through_to_safe():
    payload = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    for sample in payload["samples"]:
        if sample["label"] != "safe":
            assert analyze_sample(sample)["result"] != "safe", sample["id"]


def test_phase_three_safe_samples_remain_safe():
    payload = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    for sample in payload["samples"]:
        if sample["label"] == "safe":
            assert analyze_sample(sample)["result"] == "safe", sample["id"]


def test_phase_three_metrics_and_matrix_are_consistent():
    payload = load_dataset(DATASET_PATH)
    report = evaluate_samples(payload["samples"])
    assert report["samples"] == 200
    assert sum(sum(row.values()) for row in report["confusion_matrix"].values()) == 200
    binary = report["binary"]
    assert binary["tp"] + binary["fp"] + binary["fn"] + binary["tn"] == 200
    assert len(report["false_positives"]) == binary["fp"]
    assert len(report["false_negatives"]) == binary["fn"]
