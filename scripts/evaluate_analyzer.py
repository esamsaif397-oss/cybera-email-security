from email.utils import parseaddr

from app.analyzer import analyze_email


SAMPLES = [
    ("safe", "personal", "لنتقابل غدًا؟", "Alice <alice@gmail.com>", "مرحبًا، هل تناسبك الساعة الخامسة؟"),
    ("safe", "work", "Meeting agenda", "Bob <bob@company.com>", "Please find the agenda attached. Let me know your availability."),
    ("safe", "newsletter", "Weekly tech digest", "news@techblog.com", "Here are this week's articles about AI and cybersecurity."),
    ("safe", "receipt", "Your order #12345", "orders@shop.com", "Thank you for your order. Your receipt is attached."),
    ("safe", "statement", "Monthly statement", "no-reply@bank.com", "Your monthly statement is ready. Please use our official app to view it."),
    ("phishing", "microsoft-spoof", "Verify your account", "Microsoft Security <security@microsoft-support.xyz>", "Verify your account password immediately. http://192.168.1.1/login"),
    ("phishing", "paypal-spoof", "Urgent: confirm your account", "PayPal <service@paypa1-secure.com>", "Confirm your account and password within 24 hours or it will be suspended. http://paypal-secure.com/login"),
    ("phishing", "dhl-spoof", "Final warning: package suspended", "DHL <delivery@dhl-track.top>", "Verify your address and pay the fee. http://dhl-track.top/pay"),
    ("phishing", "otp-request", "Apple ID verification", "support@apple-id.top", "Enter your verification code and password to unlock your account. http://apple-id.top/verify"),
    ("phishing", "generic-credential", "Urgent action required", "unknown@evil.zip", "Your account will be suspended. Click here to verify your password. http://evil.zip/login"),
    ("scam", "gift-card", "You won a gift", "winner@prize.top", "Congratulations! You won a gift card. Send the gift card code and a Western Union transfer to claim it."),
    ("scam", "crypto", "Guaranteed profit", "invest@crypto.top", "Transfer Bitcoin to our wallet for guaranteed returns. Act now!"),
    ("scam", "lottery", "Claim your prize", "lottery@prize.click", "You won a financial prize. Pay the processing fee via gift cards to receive it."),
    ("scam", "romance", "I love you", "love@example.com", "Send me money via Western Union to help me."),
    ("phishing", "amazon-spoof", "Your Amazon order", "Amazon <support@amazon-secure.top>", "Confirm your account and card number. http://amazon-secure.top/confirm"),
    ("phishing", "facebook-spoof", "Your account was compromised", "Facebook <security@facebook-login.top>", "Verify your password and national ID. http://facebook-login.top/verify"),
    ("phishing", "netflix-spoof", "Payment failed", "Netflix <billing@netflix-billing.click>", "Update your card number and password to avoid suspension. http://netflix-billing.click/update"),
    ("safe", "official-microsoft", "Security tips", "Microsoft <news@microsoft.com>", "Never share your password with anyone. Microsoft will never ask for it. Visit https://www.microsoft.com/security."),
    ("safe", "official-paypal", "Your PayPal receipt", "PayPal <receipts@paypal.com>", "Thank you for your payment. View your receipt at https://www.paypal.com/receipt."),
    ("safe", "official-amazon", "Your Amazon order has shipped", "Amazon <orders@amazon.com>", "Track your package at https://www.amazon.com/orders. No action is required."),
    ("safe", "gift-card-info", "Store update", "info@shop.com", "You can buy a gift card at our store during holidays."),
    ("safe", "western-union-info", "Payment methods", "info@bank.com", "We do not accept Western Union payments. Use our official app instead."),
    ("phishing", "apple-tracking-spoof", "Your package is delayed", "Apple <support@apple-id.top>", "View tracking details at http://apple-id.top/track."),
    ("scam", "lottery-claim", "Congratulations", "winner@prize.top", "You are our winner. Claim now at http://prize.top/claim."),
    ("phishing", "final-notice", "Final notice", "unknown@evil.zip", "Your account will be deleted in 24 hours. Verify now at http://evil.zip/verify."),
]


def evaluate():
    tp = tn = fp = fn = 0
    rows = []
    for expected, name, subject, sender, body in SAMPLES:
        sender_name, sender_email = parseaddr(sender)
        result = analyze_email({
            "subject": subject,
            "sender_name": sender_name,
            "sender_email": sender_email,
            "body": body,
        })
        actual = result["result"]
        if expected == "safe":
            correct = actual == "safe"
            if correct:
                tn += 1
            else:
                fp += 1
        else:
            correct = actual in {"phishing", "scam", "high_risk"}
            if correct:
                tp += 1
            else:
                fn += 1
        if expected == "safe":
            category_correct = actual == "safe"
        else:
            category_correct = actual == expected or actual == "high_risk"
        rows.append((name, expected, actual, result["risk_score"], correct, category_correct))
    total = len(SAMPLES)
    return {
        "rows": rows,
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "total": total,
        "accuracy": (tp + tn) / total * 100,
        "category_accuracy": sum(row[5] for row in rows) / total * 100,
        "false_positive_rate": fp / (tn + fp) * 100 if tn + fp else 0,
        "false_negative_rate": fn / (tp + fn) * 100 if tp + fn else 0,
    }


def main():
    metrics = evaluate()
    for name, expected, actual, score, correct, category_correct in metrics["rows"]:
        print(f"{name:20} expected={expected:8} actual={actual:10} score={score:3} correct={correct} category_ok={category_correct}")
    print(
        f"TP={metrics['tp']} TN={metrics['tn']} FP={metrics['fp']} FN={metrics['fn']} "
        f"total={metrics['total']} accuracy={metrics['accuracy']:.1f}% "
        f"category_accuracy={metrics['category_accuracy']:.1f}% "
        f"FPR={metrics['false_positive_rate']:.1f}% FNR={metrics['false_negative_rate']:.1f}%"
    )


if __name__ == "__main__":
    main()
