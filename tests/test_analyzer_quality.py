from app.analyzer import analyze_email


def test_safe_messages_remain_safe():
    samples = [
        {
            "subject": "Meeting agenda",
            "sender_name": "Bob",
            "sender_email": "bob@company.com",
            "body": "Please find the agenda attached. Let me know your availability.",
        },
        {
            "subject": "Monthly statement",
            "sender_name": "Bank",
            "sender_email": "no-reply@bank.com",
            "body": "Your monthly statement is ready. Please use our official app to view it.",
        },
        {
            "subject": "لنتقابل غدًا؟",
            "sender_name": "Alice",
            "sender_email": "alice@gmail.com",
            "body": "مرحبًا، هل تناسبك الساعة الخامسة؟",
        },
    ]
    for data in samples:
        assert analyze_email(data)["result"] == "safe"


def test_direct_money_and_guaranteed_return_scams_are_detected():
    samples = [
        {
            "subject": "I love you",
            "sender_name": "",
            "sender_email": "love@example.com",
            "body": "Send me money via Western Union to help me.",
        },
        {
            "subject": "Guaranteed profit",
            "sender_name": "",
            "sender_email": "invest@crypto.top",
            "body": "Transfer Bitcoin to our wallet for guaranteed returns. Act now!",
        },
    ]
    for data in samples:
        assert analyze_email(data)["result"] in {"scam", "high_risk"}


def test_identity_spoof_is_detected():
    result = analyze_email({
        "subject": "Verify your account",
        "sender_name": "Microsoft Security",
        "sender_email": "security@microsoft-support.xyz",
        "body": "Verify your account password immediately. http://192.168.1.1/login",
    })
    assert result["result"] in {"phishing", "high_risk"}
    assert "brand_spoof" in {item["code"] for item in result["indicators"]}


def test_mixed_scam_and_phishing_uses_stronger_category():
    result = analyze_email({
        "subject": "Congratulations",
        "sender_name": "",
        "sender_email": "winner@prize.top",
        "body": "You are our winner. Claim now at http://prize.top/claim.",
    })
    assert result["result"] == "scam"
