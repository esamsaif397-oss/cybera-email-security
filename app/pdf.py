import io
import os
from xml.sax.saxutils import escape

import arabic_reshaper
from bidi.algorithm import get_display
from flask import current_app
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


FONT_NAME = "NotoNaskhArabic"
FONT_REGISTERED = False


def register_font():
    global FONT_REGISTERED
    if FONT_REGISTERED or FONT_NAME in pdfmetrics.getRegisteredFontNames():
        FONT_REGISTERED = True
        return
    path = os.path.join(current_app.static_folder, "fonts", "NotoNaskhArabic-Regular.ttf")
    pdfmetrics.registerFont(TTFont(FONT_NAME, path))
    pdfmetrics.registerFontFamily(FONT_NAME, normal=FONT_NAME, bold=FONT_NAME, italic=FONT_NAME, boldItalic=FONT_NAME)
    FONT_REGISTERED = True


def shaped(text):
    return get_display(arabic_reshaper.reshape(str(text or "")))


def paragraph(text, style):
    return Paragraph(escape(shaped(text)), style)


def generate_report_pdf(scan, analysis):
    register_font()
    buffer = io.BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=f"Cybera report {scan['id']}",
        author="Cybera Email Security AI",
    )
    base = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CyberTitle",
        parent=base["Title"],
        fontName=FONT_NAME,
        fontSize=20,
        leading=32,
        alignment=TA_CENTER,
        textColor=colors.HexColor("#123b75"),
    )
    normal = ParagraphStyle(
        "CyberNormal",
        parent=base["BodyText"],
        fontName=FONT_NAME,
        fontSize=12,
        leading=25,
        alignment=TA_RIGHT,
        textColor=colors.HexColor("#172033"),
    )
    small = ParagraphStyle(
        "CyberSmall",
        parent=normal,
        fontSize=10,
        leading=20,
        textColor=colors.HexColor("#526079"),
    )
    heading = ParagraphStyle(
        "CyberHeading",
        parent=normal,
        fontSize=15,
        leading=28,
        textColor=colors.HexColor("#123b75"),
        spaceBefore=10,
        spaceAfter=6,
    )
    url_style = ParagraphStyle(
        "CyberUrl",
        parent=normal,
        fontSize=9,
        leading=16,
        alignment=0,
        textColor=colors.HexColor("#526079"),
    )
    result_labels = {
        "safe": "آمن نسبيًا",
        "suspicious": "مشبوه",
        "phishing": "تصيد إلكتروني",
        "scam": "احتيال",
        "high_risk": "خطر مرتفع",
    }
    risk_labels = {"low": "منخفض", "medium": "متوسط", "high": "مرتفع", "critical": "حرج"}
    story = [
        paragraph("Cybera Email Security AI", title_style),
        paragraph("تقرير فحص البريد الإلكتروني", heading),
        paragraph(f"رقم التقرير: {scan['id']}    تاريخ الفحص: {scan['created_at']} UTC", small),
        Spacer(1, 8),
    ]
    summary = Table(
        [
            [paragraph("النتيجة", normal), paragraph(result_labels.get(scan["result"], scan["result"]), normal)],
            [paragraph("مستوى الخطورة", normal), paragraph(risk_labels.get(scan["risk_level"], scan["risk_level"]), normal)],
            [paragraph("نسبة تقييم المخاطر", normal), paragraph(f"{scan['risk_score']} / 100", normal)],
        ],
        colWidths=[55 * mm, 105 * mm],
    )
    summary.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#eef4ff")),
        ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#9db9e8")),
        ("INNERGRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#c7d6ef")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.extend([summary, Spacer(1, 10)])
    story.append(paragraph("بيانات المرسل", heading))
    sender_data = [
        [paragraph("الاسم", normal), paragraph(scan["sender_name"] or "غير محدد", normal)],
        [paragraph("البريد", normal), paragraph(scan["sender_email"] or "غير محدد", normal)],
        [paragraph("النطاق", normal), paragraph(scan["domain"] or "غير محدد", normal)],
        [paragraph("عنوان الرسالة", normal), paragraph(scan["subject"] or "بدون عنوان", normal)],
    ]
    sender_table = Table(sender_data, colWidths=[55 * mm, 105 * mm])
    sender_table.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.extend([sender_table, Spacer(1, 8)])
    story.append(paragraph("مؤشرات التصيد والاحتيال المكتشفة", heading))
    indicators = analysis.get("indicators", [])
    if indicators:
        for item in indicators:
            story.append(paragraph(f"• {item.get('title', '')}: {item.get('description', '')} (قيمة المؤشر {item.get('score', 0)})", normal))
    else:
        story.append(paragraph("لم يتم العثور على مؤشرات واضحة؛ وهذا لا يعني الأمان القطعي.", normal))
    story.append(paragraph("الروابط المكتشفة", heading))
    links = analysis.get("links", [])
    if links:
        for item in links:
            story.append(paragraph(f"• {item.get('domain', '')} — {item.get('score', 0)} / 100", normal))
            story.append(Paragraph(escape(item.get("url", "")), url_style))
            for reason in item.get("reasons", []):
                story.append(paragraph(f"   - {reason}", small))
    else:
        story.append(paragraph("لم يتم اكتشاف روابط في المحتوى المتاح.", normal))
    ai = analysis.get("ai_analysis", {})
    story.append(paragraph("تحليل أسلوب الكتابة بالذكاء الاصطناعي — تقدير احتمالي", heading))
    story.append(paragraph(f"الاحتمالية المقدرة: {ai.get('probability', 0)}%    ثقة التحليل: {ai.get('confidence', 0)}%", normal))
    story.append(paragraph(str(ai.get("label", "")), normal))
    for key, label in (("human_indicators", "مؤشرات كتابة بشرية"), ("machine_indicators", "مؤشرات توليد آلي")):
        values = ai.get(key, [])
        if values:
            story.append(paragraph(label + ": " + "؛ ".join(str(value) for value in values), normal))
    if ai.get("warning"):
        story.append(paragraph(ai["warning"], normal))
    story.append(paragraph(str(ai.get("disclaimer", "")), small))
    story.append(paragraph("التوصيات الأمنية", heading))
    for recommendation in analysis.get("recommendations", []):
        story.append(paragraph(f"• {recommendation}", normal))
    story.append(Spacer(1, 12))
    story.append(paragraph("تنبيه: هذا التقرير مساعد آلي ولا يضمن اكتشاف كل التهديدات. لا تفتح الروابط أو المرفقات قبل التحقق.", small))
    document.build(story)
    buffer.seek(0)
    return buffer
