from pathlib import Path

from app.analyzer import analyze_email
from scripts.evaluate_advanced import load_dataset


DATASET_PATH = Path(__file__).parents[1] / "data" / "evaluation_emails_diverse.json"


def test_phase_five_diverse_dataset_is_balanced_and_safe():
    payload = load_dataset(DATASET_PATH)
    samples = payload["samples"]
    assert len(samples) == 200
    assert len({sample["id"] for sample in samples}) == 200
    assert sum(sample["id"].startswith("diverse-") for sample in samples) == 80
    for label in ("safe", "phishing", "scam", "spoof"):
        assert sum(sample["label"] == label for sample in samples) == 50
    for language in ("ar", "en"):
        assert sum(sample["language"] == language for sample in samples) == 100
    assert payload["metadata"]["synthetic"] is True
    assert payload["metadata"]["real_user_data"] is False


def test_phase_five_diverse_malicious_samples_do_not_fall_through_to_safe():
    payload = load_dataset(DATASET_PATH)
    for sample in payload["samples"]:
        if sample["label"] == "safe":
            continue
        result = analyze_email({
            "subject": sample["subject"],
            "sender_name": sample["sender_name"],
            "sender_email": sample["sender_email"],
            "body": sample["body"],
            "attachments": sample["attachments"],
        })
        assert result["result"] != "safe", sample["id"]
