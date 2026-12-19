import argparse
import json
from collections import Counter
from pathlib import Path

from app.analyzer import analyze_email


TRUE_LABELS = ("safe", "phishing", "scam", "spoof")
PREDICTION_LABELS = ("safe", "suspicious", "phishing", "scam", "spoof", "high_risk")
MALICIOUS_LABELS = {"phishing", "scam", "spoof"}


def load_dataset(path):
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    samples = payload.get("samples", [])
    metadata = payload.get("metadata", {})
    if len(samples) < 200:
        raise ValueError("The evaluation set must contain at least 200 samples")
    if len({sample.get("id") for sample in samples}) != len(samples):
        raise ValueError("Evaluation sample IDs must be unique")
    if {sample.get("label") for sample in samples} != set(TRUE_LABELS):
        raise ValueError("Evaluation labels do not match the four requested categories")
    if {sample.get("language") for sample in samples} != {"ar", "en"}:
        raise ValueError("Evaluation set must contain Arabic and English samples")
    if metadata.get("synthetic") is not True or metadata.get("real_user_data") is not False:
        raise ValueError("Evaluation data must be explicitly marked as synthetic")
    return payload


def derived_prediction(analysis):
    raw = analysis["result"]
    codes = {item.get("code") for item in analysis.get("indicators", [])}
    if "brand_spoof" in codes and raw in {"suspicious", "phishing", "high_risk"}:
        return "spoof"
    return raw


def divide(numerator, denominator):
    return numerator / denominator if denominator else 0.0


def classification_metrics(tp, fp, fn, tn):
    precision = divide(tp, tp + fp)
    recall = divide(tp, tp + fn)
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "accuracy": divide(tp + tn, tp + fp + fn + tn),
        "precision": precision,
        "recall": recall,
        "f1": divide(2 * precision * recall, precision + recall),
    }


def evaluate_samples(samples):
    rows = []
    for sample in samples:
        analysis = analyze_email({
            "subject": sample.get("subject", ""),
            "sender_name": sample.get("sender_name", ""),
            "sender_email": sample.get("sender_email", ""),
            "body": sample.get("body", ""),
            "attachments": sample.get("attachments", []),
            "links": sample.get("links", []),
        })
        predicted = derived_prediction(analysis)
        rows.append({
            "id": sample["id"],
            "language": sample["language"],
            "scenario": sample["scenario"],
            "true_label": sample["label"],
            "predicted_label": predicted,
            "raw_result": analysis["result"],
            "risk_score": analysis["risk_score"],
            "indicator_codes": [item["code"] for item in analysis.get("indicators", [])],
        })

    matrix = {
        true_label: {predicted_label: 0 for predicted_label in PREDICTION_LABELS}
        for true_label in TRUE_LABELS
    }
    for row in rows:
        matrix[row["true_label"]][row["predicted_label"]] += 1

    per_category = {}
    for label in TRUE_LABELS:
        tp = sum(row["true_label"] == label and row["predicted_label"] == label for row in rows)
        fp = sum(row["true_label"] != label and row["predicted_label"] == label for row in rows)
        fn = sum(row["true_label"] == label and row["predicted_label"] != label for row in rows)
        tn = len(rows) - tp - fp - fn
        per_category[label] = classification_metrics(tp, fp, fn, tn)

    binary_tp = sum(row["true_label"] in MALICIOUS_LABELS and row["predicted_label"] != "safe" for row in rows)
    binary_fp = sum(row["true_label"] == "safe" and row["predicted_label"] != "safe" for row in rows)
    binary_fn = sum(row["true_label"] in MALICIOUS_LABELS and row["predicted_label"] == "safe" for row in rows)
    binary_tn = sum(row["true_label"] == "safe" and row["predicted_label"] == "safe" for row in rows)
    binary = classification_metrics(binary_tp, binary_fp, binary_fn, binary_tn)

    language_metrics = {}
    for language in ("ar", "en"):
        subset = [row for row in rows if row["language"] == language]
        correct = sum(row["true_label"] == row["predicted_label"] for row in subset)
        language_metrics[language] = {
            "samples": len(subset),
            "correct": correct,
            "accuracy": divide(correct, len(subset)),
        }

    false_positives = [row for row in rows if row["true_label"] == "safe" and row["predicted_label"] != "safe"]
    false_negatives = [row for row in rows if row["true_label"] in MALICIOUS_LABELS and row["predicted_label"] == "safe"]
    category_errors = [row for row in rows if row["true_label"] != row["predicted_label"]]
    correct = sum(row["true_label"] == row["predicted_label"] for row in rows)
    return {
        "methodology": {
            "analyzer": "local heuristic analyzer; no network or Mistral API call",
            "true_labels": list(TRUE_LABELS),
            "predicted_labels": list(PREDICTION_LABELS),
            "spoof_mapping": "brand_spoof with raw suspicious/phishing/high_risk is reported as spoof for evaluation only",
            "binary_rule": "safe versus non-safe; suspicious and high_risk count as non-safe predictions",
            "category_metrics": "one-vs-rest for each true label",
        },
        "samples": len(rows),
        "correct": correct,
        "accuracy": divide(correct, len(rows)),
        "macro_precision": divide(sum(item["precision"] for item in per_category.values()), len(per_category)),
        "macro_recall": divide(sum(item["recall"] for item in per_category.values()), len(per_category)),
        "macro_f1": divide(sum(item["f1"] for item in per_category.values()), len(per_category)),
        "per_category": per_category,
        "binary": binary,
        "language_metrics": language_metrics,
        "confusion_matrix": matrix,
        "raw_result_counts": dict(Counter(row["raw_result"] for row in rows)),
        "predicted_result_counts": dict(Counter(row["predicted_label"] for row in rows)),
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "category_errors": category_errors,
        "rows": rows,
    }


def percent(value):
    return f"{value * 100:.2f}%"


def md_cell(value):
    return str(value).replace("|", "\\|").replace("\n", " ")


def row_for_markdown(row):
    return "| {id} | {language} | {true_label} | {predicted_label} | {raw_result} | {risk_score} | {scenario} |".format(
        id=md_cell(row["id"]),
        language=row["language"],
        true_label=row["true_label"],
        predicted_label=row["predicted_label"],
        raw_result=row["raw_result"],
        risk_score=row["risk_score"],
        scenario=md_cell(row["scenario"]),
    )


def error_table(rows):
    if not rows:
        return "لا توجد أخطاء من هذا النوع."
    lines = [
        "| ID | Language | True label | Predicted label | Raw result | Risk score | Scenario |",
        "| --- | --- | --- | --- | --- | ---: | --- |",
    ]
    lines.extend(row_for_markdown(row) for row in rows)
    return "\n".join(lines)


def render_markdown(report):
    lines = [
        "# Phase 3 advanced analyzer evaluation",
        "",
        "## Scope and reproducibility",
        "",
        f"Evaluated **{report['samples']}** synthetic messages: 50 per true label and 100 per language. "
        "The run uses only the local analyzer and makes no network request. It is not evidence of general production accuracy.",
        "",
        "The evaluation-only `spoof` prediction is derived when `brand_spoof` accompanies a raw suspicious, phishing, or high-risk result. "
        "Raw results are retained in the JSON evidence. `suspicious` and `high_risk` remain separate columns in the confusion matrix. "
        "Category metrics are one-vs-rest; binary metrics treat every non-safe prediction as a threat alert.",
        "",
        "## Overall results",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Exact-label accuracy | {percent(report['accuracy'])} |",
        f"| Macro precision | {percent(report['macro_precision'])} |",
        f"| Macro recall | {percent(report['macro_recall'])} |",
        f"| Macro F1 | {percent(report['macro_f1'])} |",
        f"| Binary accuracy | {percent(report['binary']['accuracy'])} |",
        f"| Binary precision | {percent(report['binary']['precision'])} |",
        f"| Binary recall | {percent(report['binary']['recall'])} |",
        f"| Binary F1 | {percent(report['binary']['f1'])} |",
        "",
        "## Per-category metrics",
        "",
        "| True category | TP | FP | FN | TN | Accuracy | Precision | Recall | F1 |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for label, metrics in report["per_category"].items():
        lines.append(
            f"| {label} | {metrics['tp']} | {metrics['fp']} | {metrics['fn']} | {metrics['tn']} | "
            f"{percent(metrics['accuracy'])} | {percent(metrics['precision'])} | {percent(metrics['recall'])} | {percent(metrics['f1'])} |"
        )
    lines.extend([
        "",
        "## Confusion matrix",
        "",
        "Rows are true labels; columns are derived predictions.",
        "",
        "| True \\ Predicted | " + " | ".join(PREDICTION_LABELS) + " |",
        "| --- | " + " | ".join("---:" for _ in PREDICTION_LABELS) + " |",
    ])
    for true_label, values in report["confusion_matrix"].items():
        lines.append(f"| {true_label} | " + " | ".join(str(values[label]) for label in PREDICTION_LABELS) + " |")
    lines.extend([
        "",
        "## Language breakdown",
        "",
        "| Language | Samples | Exact-label correct | Accuracy |",
        "| --- | ---: | ---: | ---: |",
    ])
    for language, metrics in report["language_metrics"].items():
        lines.append(f"| {language} | {metrics['samples']} | {metrics['correct']} | {percent(metrics['accuracy'])} |")
    lines.extend([
        "",
        "## False positives (safe messages predicted non-safe)",
        "",
        error_table(report["false_positives"]),
        "",
        "## False negatives (malicious messages predicted safe)",
        "",
        error_table(report["false_negatives"]),
        "",
        "## All category errors",
        "",
        error_table(report["category_errors"]),
        "",
        "## Raw result distribution",
        "",
        "| Raw result | Count |",
        "| --- | ---: |",
    ])
    for label, count in sorted(report["raw_result_counts"].items()):
        lines.append(f"| {label} | {count} |")
    lines.extend([
        "",
        "## Interpretation",
        "",
        "False positives and false negatives are listed above with stable sample IDs so each error can be reproduced. "
        "These results describe this synthetic set only and must not be presented as a guarantee for real email traffic.",
        "",
    ])
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Evaluate the Phase 3 synthetic email set")
    parser.add_argument("--dataset", default="data/evaluation_emails.json")
    parser.add_argument("--output-dir", default="docs/phase-three")
    args = parser.parse_args()
    payload = load_dataset(args.dataset)
    report = evaluate_samples(payload["samples"])
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "evaluation-results.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "evaluation-report.md").write_text(render_markdown(report), encoding="utf-8")
    print(json.dumps({
        "samples": report["samples"],
        "accuracy": report["accuracy"],
        "macro_f1": report["macro_f1"],
        "binary": report["binary"],
        "false_positives": len(report["false_positives"]),
        "false_negatives": len(report["false_negatives"]),
        "category_errors": len(report["category_errors"]),
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
