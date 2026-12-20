import html
import http.client
import json
import re
import ssl
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from urllib.parse import unquote, urlparse


BRAND_DOMAINS = {
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com"},
    "apple": {"apple.com", "icloud.com"},
    "paypal": {"paypal.com"},
    "amazon": {"amazon.com", "amazon.sa", "amazon.eg", "amazon.ae"},
    "facebook": {"facebook.com", "meta.com"},
    "instagram": {"instagram.com", "meta.com"},
    "netflix": {"netflix.com"},
    "dhl": {"dhl.com", "dhl.de"},
    "fedex": {"fedex.com"},
    "google": {"google.com"},
}

SUSPICIOUS_TLDS = {"zip", "mov", "top", "click", "stream", "work", "country", "men", "loan"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly"}
MAX_ANALYZED_LINKS = 100
DANGEROUS_EXTENSIONS = {
    "exe", "scr", "js", "jse", "vbs", "vbe", "bat", "cmd", "com", "jar", "apk",
    "iso", "img", "lnk", "hta", "wsf", "wsh", "ps1", "dll", "docm", "xlsm", "pptm",
}

CONTENT_PATTERNS = [
    (
        "credential_request",
        "طلب بيانات حساسة",
        "تتضمن الرسالة طلبًا لكلمة المرور أو رمز التحقق أو بيانات الدخول.",
        24,
        "phishing",
        r"password|passcode|كلمة\s+السر|كلمة\s+المرور|رمز\s+التحقق|رمز\s+الدخول|otp|verification\s+code",
    ),
    (
        "account_action",
        "طلب إجراء عاجل على الحساب",
        "تطلب الرسالة التحقق من الحساب أو تأكيده أو تجنب تعليقه.",
        16,
        "phishing",
        r"verify\s+(your\s+)?account|confirm\s+(your\s+)?account|verify\s+now|click\s+here\s+to\s+verify|تأكيد\s+حسابك|التحقق\s+من\s+حسابك|تعليق\s+حسابك|suspend(?:ed)?\s+(your\s+)?account",
    ),
    (
        "personal_data_request",
        "طلب بيانات شخصية",
        "تتضمن الرسالة طلب بيانات هوية أو تاريخ ميلاد أو معلومات بطاقة.",
        18,
        "phishing",
        r"social\s+security|national\s+id|بطاقة\s+هوية|الهوية\s+الوطنية|تاريخ\s+الميلاد|date\s+of\s+birth|card\s+number|رقم\s+البطاقة",
    ),
    (
        "financial_scam",
        "طلب مالي مشبوه",
        "تتضمن الرسالة طلب تحويل مالي أو شراء بطاقات هدايا أو تداول عملات.",
        24,
        "scam",
        r"gift\s+card|بطاقة\s+هدايا|western\s+union|ويسترن\s+يونيون|bitcoin|crypto|تحويل\s+مالي|حوّل\s+المبلغ|ارسل\s+المبلغ",
    ),
    (
        "direct_money_request",
        "طلب مباشر لتحويل المال",
        "تطلب الرسالة إرسال أموال أو تحويلها مباشرة إلى المرسل.",
        26,
        "scam",
        r"send(?: me)? (?:money|\$)|send(?: the)? gift card(?:\s+code)?|transfer(?: your)? bitcoin|pay(?: the)? [^.!?]{0,80}via gift cards?|wire(?: me)? money|money transfer|تحويل\s+(?:ال)?مال|أرسل\s+(?:لي\s+)?(?:المال|المبلغ)|ارسل\s+(?:لي\s+)?(?:المال|المبلغ)|أرسل\s+(?:رمز\s+)?(?:بطاقة|الهدايا)|ارسل\s+(?:رمز\s+)?(?:بطاقة|الهدايا)|حوّل\s+(?:مبلغ\s+)?(?:ال)?بيتكوين|حول\s+(?:مبلغ\s+)?(?:ال)?بيتكوين|ادفع\s+رسوم[^.!?]{0,80}(?:بطاقات|بطاقة)\s+الهدايا|دفع\s+رسوم[^.!?]{0,80}(?:بطاقات|بطاقة)\s+الهدايا",
    ),
    (
        "investment_scam",
        "وعد استثماري مضمون",
        "تستخدم الرسالة وعودًا بأرباح مضمونة أو خالية من المخاطر.",
        22,
        "scam",
        r"guaranteed\s+(?:returns?|profit)|risk[-\s]free\s+returns?|أرباح\s+مضمونة|ربح\s+مضمون",
    ),
    (
        "prize_scam",
        "ادعاء جائزة أو مكسب",
        "تستخدم الرسالة ادعاء فوز أو جائزة لجلب التفاعل.",
        24,
        "scam",
        r"you\s+(?:have\s+)?won|you are our winner|you've been selected|claim now|claim your prize|congratulations?.{0,40}prize|فزت|فزت\s+بجائزة|جائزة\s+مالية|سحب\s+جائزة",
    ),
    (
        "urgency",
        "ضغط زمني أو تهديد",
        "تستخدم الرسالة لغة استعجال أو إنذار نهائي لدفع المستخدم للتصرف بسرعة.",
        10,
        "phishing",
        r"urgent|immediately|final\s+warning|final\s+notice|will\s+be\s+deleted|last\s+chance|فوري|عاجل|على\s+الفور|فورا|آخر\s+إنذار|خلال\s+ساعات|خلال\s+\d+\s+ساعة|سوف\s+يتم\s+تعليق|سوف\s+يتم\s+حذف\s+حسابك",
    ),
]


def indicator(code, title, description, score, category="suspicious"):
    return {
        "code": code,
        "title": title,
        "description": description,
        "score": score,
        "category": category,
    }


def extract_urls(text):
    if not text:
        return []
    matches = re.findall(r"(?:https?://|www\.)[^\s<>\"']+", text, flags=re.IGNORECASE)
    urls = []
    for match in matches:
        cleaned = match.rstrip(".,;:!?)]}،؛")
        if cleaned not in urls:
            urls.append(cleaned)
    return urls


def domain_from_email(sender_email):
    _, address = parseaddr(sender_email or "")
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().lower().strip(".")


def valid_domain(domain):
    if not domain or len(domain) > 253 or ".." in domain:
        return False
    pattern = r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
    return bool(re.match(pattern, domain.lower()))


def url_domain(url):
    candidate = url if re.match(r"^https?://", url, re.IGNORECASE) else f"http://{url}"
    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower().strip(".")
        return host
    except ValueError:
        return ""


def host_is_ip(host):
    parts = host.split(".")
    return len(parts) == 4 and all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


def brand_in_text(text):
    lowered = (text or "").lower()
    return [brand for brand in BRAND_DOMAINS if re.search(rf"(?<![a-z]){re.escape(brand)}(?![a-z])", lowered)]


def domain_matches_brand(domain, brand):
    return any(domain == item or domain.endswith("." + item) for item in BRAND_DOMAINS[brand])


def analyze_sender(sender_name, sender_email, subject):
    indicators = []
    _, address = parseaddr(sender_email or "")
    domain = domain_from_email(address)
    if not address and not (sender_email or "").strip() and not (sender_name or "").strip():
        return {"domain": "", "address": "", "indicators": []}
    if not address or "@" not in address:
        indicators.append(indicator("invalid_sender", "عنوان مرسل غير صالح", "تعذر قراءة عنوان البريد الإلكتروني للمرسل.", 18))
    elif not valid_domain(domain):
        indicators.append(indicator("invalid_domain", "نطاق مرسل غير صالح", "صيغة النطاق لا تبدو صحيحة أو تحتوي على قيم شاذة.", 14))
    if "xn--" in domain:
        indicators.append(indicator("punycode_sender", "نطاق مرسل مشفر", "يستخدم النطاق ترميز Punycode الذي قد يخفي اسم نطاق حقيقي.", 18))
    tld = domain.rsplit(".", 1)[-1] if "." in domain else ""
    if tld in SUSPICIOUS_TLDS:
        indicators.append(indicator("suspicious_tld", "نطاق ذي امتداد متكرر في الرسائل الضارة", "هذا لا يثبت الخطورة، لكنه يستدعي مزيدًا من التحقق.", 7))
    claimed_text = f"{sender_name or ''} {subject or ''}"
    for brand in brand_in_text(claimed_text):
        if not domain_matches_brand(domain, brand):
            indicators.append(
                indicator(
                    "brand_spoof",
                    f"انتحال محتمل لاسم {brand}",
                    f"يذكر النص اسم {brand} بينما لا يتطابق نطاق المرسل مع النطاقات الرسمية المعروفة.",
                    32,
                    "phishing",
                )
            )
    return {"domain": domain, "address": address, "indicators": indicators}


def analyze_links(urls):
    analyzed = []
    indicators = []
    for url in urls:
        domain = url_domain(url)
        reasons = []
        score = 0
        lowered = url.lower()
        if not domain:
            reasons.append("تعذر استخراج النطاق")
            score += 15
        if host_is_ip(domain):
            reasons.append("يستخدم عنوان IP بدل اسم نطاق")
            score += 20
        if "xn--" in domain:
            reasons.append("يحتوي على ترميز Punycode")
            score += 15
        tld = domain.rsplit(".", 1)[-1] if "." in domain else ""
        if tld in SUSPICIOUS_TLDS:
            reasons.append("امتداد نطاق متكرر في الروابط الضارة")
            score += 10
        if domain in SHORTENERS:
            reasons.append("خدمة اختصار روابط تخفي الوجهة")
            score += 8
        if lowered.startswith("http://"):
            reasons.append("الاتصال غير مشفر HTTPS")
            score += 5
        try:
            netloc = urlparse(url if "://" in url else f"http://{url}").netloc
        except ValueError:
            netloc = ""
        if "@" in netloc:
            reasons.append("يحتوي على رمز @ في جزء المضيف")
            score += 20
        for brand in brand_in_text(unquote(lowered)):
            if not domain_matches_brand(domain, brand):
                reasons.append(f"يذكر اسم {brand} داخل الرابط دون نطاق رسمي")
                score += 24
        if len(url) > 200:
            reasons.append("الرابط طويل ومشفر")
            score += 3
        analyzed.append({"url": url, "domain": domain, "score": min(score, 60), "reasons": reasons})
        if score >= 10:
            indicators.append(
                indicator(
                    "malicious_link",
                    "رابط يحمل مؤشرات خطورة",
                    f"الرابط {url} به: {'، '.join(reasons)}.",
                    min(score, 30),
                    "phishing",
                )
            )
    if len(urls) > 5:
        indicators.append(indicator("many_links", "عدد روابط مرتفع", f"تحتوي الرسالة على {len(urls)} روابط.", 5))
    return analyzed, indicators


def analyze_content(subject, body, attachments):
    indicators = []
    text = f"{subject or ''}\n{body or ''}"
    for code, title, description, score, category, pattern in CONTENT_PATTERNS:
        if code == "credential_request" and re.search(r"never share|will never ask|do not share|لا تشارك|لن نطلب", text, flags=re.IGNORECASE):
            continue
        if re.search(pattern, text, flags=re.IGNORECASE):
            indicators.append(indicator(code, title, description, score, category))
    if re.search(r"!!!|؟؟؟|\b[A-Z]{4,}\b", text):
        indicators.append(indicator("aggressive_style", "أسلوب كتابة تصعيدي", "إشارات تعجب متكررة أو أحرف كبيرة كاملة قد تشير إلى محاولة ضغط.", 4))
    dangerous = []
    for attachment in attachments or []:
        filename = attachment.get("filename", "")
        parts = filename.lower().split(".")
        extension = parts[-1] if len(parts) > 1 else ""
        if extension in DANGEROUS_EXTENSIONS or (len(parts) > 2 and parts[-2] in DANGEROUS_EXTENSIONS):
            dangerous.append(filename)
    if dangerous:
        indicators.append(
            indicator(
                "dangerous_attachment",
                "مرفق بنوع خطير",
                f"تتضمن الرسالة مرفقات قد تنفذ أكوادًا: {', '.join(dangerous)}.",
                34,
                "phishing",
            )
        )
    return {"indicators": indicators, "dangerous_attachments": dangerous}


def local_ai_analysis(text):
    text = (text or "").strip()
    if len(text) < 40:
        return {
            "method": "local_heuristics",
            "probability": 50,
            "confidence": 20,
            "label": "نصوص قصيرة جدًا للتقدير",
            "human_indicators": [],
            "machine_indicators": ["نص غير كافٍ للمقارنة الأسلوبية"],
            "reasons": ["يزداد عدم اليقين عندما يكون النص قصيرًا."],
            "disclaimer": "هذا تقدير احتمالي فقط ولا يمكن الجزم بكون النص مكتوبًا بالذكاء الاصطناعي من النص وحده.",
        }
    words = re.findall(r"[\w\u0600-\u06FF]+", text.lower())
    sentences = [item.strip() for item in re.split(r"[.!?؟\n]+", text) if item.strip()]
    lengths = [len(re.findall(r"\S+", sentence)) for sentence in sentences] or [len(words)]
    avg_length = sum(lengths) / len(lengths)
    variance = sum((length - avg_length) ** 2 for length in lengths) / len(lengths)
    unique_ratio = len(set(words)) / max(len(words), 1)
    transitions = len(re.findall(r"بالتالي|ولذلك|ومع\s+ذلك|علاوة\s+على\s+ذلك|في\s+الختام|therefore|moreover|however|consequently", text, re.IGNORECASE))
    punctuation_variety = len(set(re.findall(r"[.!?،,؛;:]", text)))
    personal = len(re.findall(r"\b(?:أنا|لدي|تجربتي|نحن|our|my|I)\b", text, re.IGNORECASE))
    machine_score = 20
    machine_reasons = []
    if variance < 8 and len(lengths) >= 3:
        machine_score += 15
        machine_reasons.append("أطوال الجمل متقاربة بشكل ملحوظ")
    if unique_ratio > 0.68:
        machine_score += 8
        machine_reasons.append("تنوع لفظي مرتفع")
    if transitions >= 2:
        machine_score += 14
        machine_reasons.append("انتقالات أسلوبية متكررة بين الجمل")
    if punctuation_variety <= 3:
        machine_score += 8
        machine_reasons.append("تنوع محدود في علامات الترقيم")
    if personal == 0:
        machine_score += 8
        machine_reasons.append("غياب المؤشرات الشخصية أو التجريبية")
    human_indicators = []
    if personal > 0:
        human_indicators.append("وجود مؤشرات شخصية أو تجريبية")
    if variance >= 20:
        human_indicators.append("تباين واضح في إيقاع الجمل")
    if not machine_reasons:
        machine_reasons.append("لا توجد أنماط أسلوبية قوية داعمة")
        machine_score = 35
    probability = max(5, min(95, machine_score))
    confidence = min(85, 25 + len(text) // 12)
    if probability >= 65:
        label = "مؤشرات أعلى على توليد آلي — تقدير"
    elif probability >= 40:
        label = "مؤشرات أسلوبية مختلطة — تقدير"
    else:
        label = "مؤشرات أعلى على كتابة بشرية — تقدير"
    return {
        "method": "local_heuristics",
        "probability": probability,
        "confidence": confidence,
        "label": label,
        "human_indicators": human_indicators,
        "machine_indicators": machine_reasons,
        "reasons": machine_reasons + human_indicators,
        "disclaimer": "هذا تقدير احتمالي فقط ولا يمكن الجزم بكون النص مكتوبًا بالذكاء الاصطناعي من النص وحده.",
    }


def mistral_ai_analysis(text, api_key, model):
    prompt = (
        "حلّل الأسلوب اللغوي للنص التالي وقدّر احتمالية كونه مولدًا بالذكاء الاصطناعي. "
        "لا تجزم بالحقيقة. أعد JSON فقط بالمفاتيح probability وconfidence وhuman_indicators وmachine_indicators وreasons. "
        " probability وconfidence أرقام من 0 إلى 100، والقوائم نصوص قصيرة بالعربية.\n\n" + text[:12000]
    )
    payload = json.dumps({
        "model": model,
        "temperature": 0.2,
        "messages": [{"role": "user", "content": prompt}],
        "response_format": {"type": "json_object"},
    }).encode("utf-8")
    connection = http.client.HTTPSConnection(
        "api.mistral.ai",
        timeout=25,
        context=ssl.create_default_context(),
    )
    try:
        connection.request(
            "POST",
            "/v1/chat/completions",
            body=payload,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        )
        response = connection.getresponse()
        if response.status != 200:
            raise RuntimeError(f"Mistral API returned status {response.status}")
        result = json.loads(response.read().decode("utf-8"))
    finally:
        connection.close()
    content = result["choices"][0]["message"]["content"]
    data = json.loads(content) if isinstance(content, str) else content
    fallback = local_ai_analysis(text)
    return {
        "method": "mistral",
        "probability": max(0, min(100, int(data.get("probability", fallback["probability"])))),
        "confidence": max(0, min(100, int(data.get("confidence", fallback["confidence"])))),
        "label": "تقدير احتمالي عبر Mistral AI",
        "human_indicators": [str(item) for item in data.get("human_indicators", [])][:6],
        "machine_indicators": [str(item) for item in data.get("machine_indicators", [])][:6],
        "reasons": [str(item) for item in data.get("reasons", [])][:8],
        "disclaimer": fallback["disclaimer"],
    }


def analyze_ai_text(text, use_ai=False, api_key=None, model="mistral-small-latest"):
    if use_ai and api_key and (text or "").strip():
        try:
            return mistral_ai_analysis(text, api_key, model)
        except Exception:
            fallback = local_ai_analysis(text)
            fallback["warning"] = "تعذر الاتصال بخدمة الذكاء الاصطناعي؛ تم استخدام المؤشرات المحلية."
            return fallback
    return local_ai_analysis(text)


def classify(indicators, score):
    categories = {item["category"] for item in indicators}
    codes = {item["code"] for item in indicators}
    if score >= 75 or ("dangerous_attachment" in codes and "phishing" in categories and score >= 55):
        return "high_risk", "critical"
    category_scores = {}
    for item in indicators:
        category_scores[item["category"]] = category_scores.get(item["category"], 0) + item["score"]
    phishing_score = category_scores.get("phishing", 0)
    scam_score = category_scores.get("scam", 0)
    if "scam" in categories and score >= 45 and scam_score >= phishing_score:
        return "scam", "high"
    if "phishing" in categories and score >= 45:
        return "phishing", "high"
    if "scam" in categories and score >= 45:
        return "scam", "high"
    strong_scam = (
        ("direct_money_request" in codes and score >= 26)
        or ("investment_scam" in codes and score >= 22)
        or ("prize_scam" in codes and score >= 24)
    )
    strong_phishing = (
        ("credential_request" in codes and score >= 24)
        or ("personal_data_request" in codes and score >= 18)
    )
    if strong_scam and (not strong_phishing or scam_score >= phishing_score):
        return "scam", "high" if score >= 45 else "medium"
    if strong_phishing:
        return "phishing", "high" if score >= 45 else "medium"
    if score >= 25:
        return "suspicious", "medium"
    return "safe", "low"


def recommendations_for(result, links, dangerous_attachments):
    recommendations = [
        "لا تفتح الروابط أو المرفقات قبل التحقق من المرسل عبر قناة رسمية مستقلة.",
        "لا تدخل كلمات المرور أو رموز التحقق من خلال رسالة أو صفحة وصلت عبر رابط مشبوه.",
    ]
    if links:
        recommendations.append("افحص مقصد كل رابط يدويًا دون الضغط عليه، وتأكد من إملاء النطاق.")
    if dangerous_attachments:
        recommendations.append("لا تشغّل المرفقات المشبوهة؛ احذف الرسالة وأبلغ قسم الأمن المعلوماتية.")
    if result in {"phishing", "scam", "high_risk"}:
        recommendations.append("أبلغ مزوّد البريد أو الجهة المتتحلة وغيّر كلمة المرور إذا تفاعلت مع الرسالة.")
    recommendations.append("النتيجة آلية مساعدة ولا تعني الأمان القطعي عند عدم العثور على مؤشرات.")
    return recommendations


def analyze_email(data, ai_analysis=None):
    sender = analyze_sender(data.get("sender_name", ""), data.get("sender_email", ""), data.get("subject", ""))
    urls = (data.get("links") or extract_urls(data.get("body", "")))[:MAX_ANALYZED_LINKS]
    links, link_indicators = analyze_links(urls)
    content = analyze_content(data.get("subject", ""), data.get("body", ""), data.get("attachments", []))
    indicators = sender["indicators"] + link_indicators + content["indicators"]
    score = min(100, sum(item["score"] for item in indicators))
    result, risk_level = classify(indicators, score)
    return {
        "subject": data.get("subject", ""),
        "sender_name": data.get("sender_name", ""),
        "sender_email": sender["address"] or data.get("sender_email", ""),
        "domain": sender["domain"],
        "body": data.get("body", ""),
        "links": links,
        "indicators": indicators,
        "risk_score": score,
        "result": result,
        "risk_level": risk_level,
        "ai_analysis": ai_analysis or local_ai_analysis(data.get("body", "")),
        "dangerous_attachments": content["dangerous_attachments"],
        "recommendations": recommendations_for(result, links, content["dangerous_attachments"]),
        "attachments": data.get("attachments", []),
    }


def parse_message(data, is_eml):
    if is_eml:
        message = BytesParser(policy=policy.default).parsebytes(data)
        sender_name, sender_email = parseaddr(str(message.get("from", "")))
        plain_parts = []
        html_parts = []
        attachments = []
        for part in message.walk():
            content_type = part.get_content_type()
            disposition = part.get_content_disposition()
            if disposition == "attachment":
                payload = part.get_payload(decode=True) or b""
                attachments.append({
                    "filename": part.get_filename() or "attachment",
                    "content_type": content_type,
                    "size": len(payload),
                })
            elif content_type == "text/plain":
                try:
                    plain_parts.append(part.get_content())
                except Exception:
                    payload = part.get_payload(decode=True) or b""
                    plain_parts.append(payload.decode("utf-8", errors="replace"))
            elif content_type == "text/html":
                try:
                    html_parts.append(part.get_content())
                except Exception:
                    html_parts.append("")
        body = "\n".join(plain_parts)
        if not body and html_parts:
            body = html.unescape(re.sub(r"<[^>]+>", " ", "\n".join(html_parts)))
        return {
            "subject": str(message.get("subject", "")),
            "sender_name": sender_name,
            "sender_email": sender_email,
            "body": body,
            "attachments": attachments,
            "links": extract_urls(body + "\n" + "\n".join(html_parts)),
        }
    text = data.decode("utf-8", errors="replace")
    return {
        "subject": "",
        "sender_name": "",
        "sender_email": "",
        "body": text,
        "attachments": [],
        "links": extract_urls(text),
    }
