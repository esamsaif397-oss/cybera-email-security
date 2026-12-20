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


def test_strong_content_indicators_do_not_fall_through_to_safe():
    samples = [
        {
            "subject": "رمز التحقق المطلوب",
            "sender_name": "الدعم",
            "sender_email": "support@otp-check.example",
            "body": "أدخل رمز التحقق وكلمة المرور لفتح حسابك الآن: http://otp-check.example/verify",
        },
        {
            "subject": "Confirm your bank details",
            "sender_name": "Bank",
            "sender_email": "alerts@bank-verify.example",
            "body": "Verify your national ID and card number immediately: http://bank-verify.example/confirm",
        },
        {
            "subject": "ربح مضمون",
            "sender_name": "فرصة استثمار",
            "sender_email": "invest@crypto.example",
            "body": "حوّل البيتكوين إلى محفظتنا للحصول على أرباح مضمونة: http://crypto.example/invest",
        },
        {
            "subject": "استلم جائزتك المالية",
            "sender_name": "السحب",
            "sender_email": "lottery@lottery.example",
            "body": "فزت بجائزة مالية. ادفع رسوم المعالجة ببطاقات الهدايا: http://lottery.example/claim",
        },
    ]
    for data in samples:
        assert analyze_email(data)["result"] in {"phishing", "scam", "high_risk"}


def test_informational_payment_mentions_remain_safe():
    samples = [
        {
            "subject": "Store update",
            "sender_name": "Shop",
            "sender_email": "info@shop.example",
            "body": "You can buy a gift card at our store during holidays.",
        },
        {
            "subject": "Payment methods",
            "sender_name": "Bank",
            "sender_email": "info@bank.example",
            "body": "We do not accept Western Union payments. Use our official app instead.",
        },
    ]
    for data in samples:
        assert analyze_email(data)["result"] == "safe"


def test_transactional_scam_requests_are_detected():
    samples = [
        {
            "subject": "Your gift code",
            "sender_name": "Reward",
            "sender_email": "gift@reward.example",
            "body": "Send the gift card code to activate your reward: http://reward.example/activate",
        },
        {
            "subject": "Bitcoin wallet transfer",
            "sender_name": "Investment",
            "sender_email": "wallet@bitcoin.example",
            "body": "Transfer your Bitcoin to our wallet now: http://bitcoin.example/wallet",
        },
        {
            "subject": "Prize collection fee",
            "sender_name": "Winner",
            "sender_email": "winner@winner.example",
            "body": "Pay the prize collection fee via gift cards: http://winner.example/fee",
        },
        {
            "subject": "رمز الهدية",
            "sender_name": "الجائزة",
            "sender_email": "gift@reward.example",
            "body": "أرسل رمز بطاقة الهدايا لتفعيل جائزتك: http://reward.example/activate",
        },
        {
            "subject": "محفظة البيتكوين",
            "sender_name": "الاستثمار",
            "sender_email": "wallet@bitcoin.example",
            "body": "حوّل مبلغ البيتكوين إلى محفظتنا الآن: http://bitcoin.example/wallet",
        },
        {
            "subject": "رسوم استلام الجائزة",
            "sender_name": "الفائز",
            "sender_email": "winner@winner.example",
            "body": "ادفع رسوم استلام الجائزة ببطاقات الهدايا: http://winner.example/fee",
        },
    ]
    for data in samples:
        assert analyze_email(data)["result"] in {"scam", "high_risk"}
