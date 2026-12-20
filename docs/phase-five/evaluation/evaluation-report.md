# Phase 3 advanced analyzer evaluation

## Scope and reproducibility

Evaluated **200** synthetic messages: 50 per true label and 100 per language. The run uses only the local analyzer and makes no network request. It is not evidence of general production accuracy.

The evaluation-only `spoof` prediction is derived when `brand_spoof` accompanies a raw suspicious, phishing, or high-risk result. Raw results are retained in the JSON evidence. `suspicious` and `high_risk` remain separate columns in the confusion matrix. Category metrics are one-vs-rest; binary metrics treat every non-safe prediction as a threat alert.

## Overall results

| Metric | Value |
| --- | ---: |
| Exact-label accuracy | 98.00% |
| Macro precision | 100.00% |
| Macro recall | 98.00% |
| Macro F1 | 98.96% |
| Binary accuracy | 100.00% |
| Binary precision | 100.00% |
| Binary recall | 100.00% |
| Binary F1 | 100.00% |

## Per-category metrics

| True category | TP | FP | FN | TN | Accuracy | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| safe | 50 | 0 | 0 | 150 | 100.00% | 100.00% | 100.00% | 100.00% |
| phishing | 46 | 0 | 4 | 150 | 98.00% | 100.00% | 92.00% | 95.83% |
| scam | 50 | 0 | 0 | 150 | 100.00% | 100.00% | 100.00% | 100.00% |
| spoof | 50 | 0 | 0 | 150 | 100.00% | 100.00% | 100.00% | 100.00% |

## Confusion matrix

Rows are true labels; columns are derived predictions.

| True \ Predicted | safe | suspicious | phishing | scam | spoof | high_risk |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| safe | 50 | 0 | 0 | 0 | 0 | 0 |
| phishing | 0 | 0 | 46 | 0 | 0 | 4 |
| scam | 0 | 0 | 0 | 50 | 0 | 0 |
| spoof | 0 | 0 | 0 | 0 | 50 | 0 |

## Language breakdown

| Language | Samples | Exact-label correct | Accuracy |
| --- | ---: | ---: | ---: |
| ar | 100 | 98 | 98.00% |
| en | 100 | 98 | 98.00% |

## False positives (safe messages predicted non-safe)

لا توجد أخطاء من هذا النوع.

## False negatives (malicious messages predicted safe)

لا توجد أخطاء من هذا النوع.

## All category errors

| ID | Language | True label | Predicted label | Raw result | Risk score | Scenario |
| --- | --- | --- | --- | --- | ---: | --- |
| phishing-ar-02-05 | ar | phishing | high_risk | high_risk | 58 | otp_request |
| diverse-phishing-ar-10 | ar | phishing | high_risk | high_risk | 58 | diverse-dangerous_attachment |
| phishing-en-02-05 | en | phishing | high_risk | high_risk | 58 | otp_request |
| diverse-phishing-en-10 | en | phishing | high_risk | high_risk | 58 | diverse-dangerous_attachment |

## Raw result distribution

| Raw result | Count |
| --- | ---: |
| high_risk | 49 |
| phishing | 51 |
| safe | 50 |
| scam | 50 |

## Interpretation

False positives and false negatives are listed above with stable sample IDs so each error can be reproduced. These results describe this synthetic set only and must not be presented as a guarantee for real email traffic.
