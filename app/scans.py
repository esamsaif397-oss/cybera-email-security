import csv
import io
import json

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, url_for

from .analyzer import analyze_ai_text, analyze_email, extract_urls, parse_message
from .crypto import decrypt_text, encrypt_text
from .db import get_db
from .pdf import generate_report_pdf
from .security import login_required


bp = Blueprint("scans", __name__)

RESULT_LABELS = {
    "safe": "آمن نسبيًا",
    "suspicious": "مشبوه",
    "phishing": "تصيد إلكتروني",
    "scam": "احتيال",
    "high_risk": "خطر مرتفع",
}
RISK_LABELS = {"low": "منخفض", "medium": "متوسط", "high": "مرتفع", "critical": "حرج"}


def owned_scan(scan_id):
    scan = get_db().execute(
        "SELECT * FROM scans WHERE id = ? AND user_id = ?",
        (scan_id, g_user_id()),
    ).fetchone()
    if scan is None:
        abort(404)
    return scan


def g_user_id():
    return g.user["id"]


def scan_payload(scan):
    analysis = json.loads(scan["analysis_json"])
    analysis["links"] = json.loads(scan["links_json"])
    return analysis


def csv_safe(value):
    text = str(value or "")
    if text.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


@bp.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    user_id = g_user_id()
    counts = {key: 0 for key in RESULT_LABELS}
    for row in db.execute("SELECT result, COUNT(*) AS count FROM scans WHERE user_id = ? GROUP BY result", (user_id,)):
        if row["result"] in counts:
            counts[row["result"]] = row["count"]
    recent = db.execute(
        "SELECT * FROM scans WHERE user_id = ? ORDER BY id DESC LIMIT 6", (user_id,)
    ).fetchall()
    weekly = {key: 0 for key in RESULT_LABELS}
    monthly = {key: 0 for key in RESULT_LABELS}
    for row in db.execute(
        "SELECT result, COUNT(*) AS count FROM scans WHERE user_id = ? AND created_at >= datetime('now', '-7 days') GROUP BY result",
        (user_id,),
    ):
        if row["result"] in weekly:
            weekly[row["result"]] = row["count"]
    for row in db.execute(
        "SELECT result, COUNT(*) AS count FROM scans WHERE user_id = ? AND created_at >= datetime('now', '-30 days') GROUP BY result",
        (user_id,),
    ):
        if row["result"] in monthly:
            monthly[row["result"]] = row["count"]
    total = sum(counts.values())
    return render_template(
        "dashboard.html",
        counts=counts,
        total=total,
        recent=recent,
        weekly=weekly,
        monthly=monthly,
        result_labels=RESULT_LABELS,
        risk_labels=RISK_LABELS,
    )


@bp.route("/scan", methods=["GET", "POST"])
@login_required
def scan():
    if request.method == "POST":
        upload = request.files.get("message_file")
        if upload and upload.filename:
            filename = upload.filename.lower()
            if not filename.endswith((".eml", ".txt")):
                flash("نوع الملف غير مدعوم. ارفع ملف EML أو TXT فقط.", "error")
                return render_template("scan.html"), 400
            is_eml = filename.endswith(".eml")
            raw = upload.read()
            if not raw:
                flash("الملف فارغ. اختر ملف رسالة غير فارغ.", "error")
                return render_template("scan.html"), 400
            if len(raw) > current_app.config["MAX_CONTENT_LENGTH"]:
                flash("حجم الملف أكبر من الحد المسموح 2 ميجابايت.", "error")
                return render_template("scan.html"), 413
            if not is_eml and b"\x00" in raw:
                flash("ملف TXT يحتوي على بيانات ثنائية غير مدعومة.", "error")
                return render_template("scan.html"), 400
            try:
                data = parse_message(raw, is_eml)
            except Exception:
                flash("تعذر قراءة ملف الرسالة. تأكد من صيغة EML أو TXT.", "error")
                return render_template("scan.html"), 400
        else:
            mode = request.form.get("input_mode", "paste")
            if mode == "sender":
                data = {
                    "subject": request.form.get("sender_subject", "").strip(),
                    "sender_name": request.form.get("sender_name", "").strip(),
                    "sender_email": request.form.get("sender_email", "").strip(),
                    "body": "",
                    "attachments": [],
                    "links": [],
                }
            else:
                data = {
                    "subject": request.form.get("subject", "").strip(),
                    "sender_name": "",
                    "sender_email": "",
                    "body": request.form.get("body", ""),
                    "attachments": [],
                    "links": extract_urls(request.form.get("body", "")),
                }
        if not any([data.get("subject"), data.get("sender_email"), data.get("body")]):
            flash("أدخل نص الرسالة أو عنوان المرسل أو ارفع ملفًا.", "error")
            return render_template("scan.html"), 400
        save_content = request.form.get("save_content") == "on"
        allow_ai = request.form.get("allow_ai") == "on"
        ai_analysis = analyze_ai_text(
            data.get("body", ""),
            use_ai=allow_ai,
            api_key=current_app.config.get("MISTRAL_API_KEY"),
            model=current_app.config.get("MISTRAL_MODEL", "mistral-small-latest"),
        )
        analysis = analyze_email(data, ai_analysis=ai_analysis)
        stored_analysis = {key: value for key, value in analysis.items() if key != "body"}
        db = get_db()
        cursor = db.execute(
            """
            INSERT INTO scans (
                user_id, subject, sender_name, sender_email, domain, content, result,
                risk_level, risk_score, analysis_json, links_json, message_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                g_user_id(),
                analysis["subject"],
                analysis["sender_name"],
                analysis["sender_email"],
                analysis["domain"],
                encrypt_text(data.get("body", "")) if save_content else None,
                analysis["result"],
                analysis["risk_level"],
                analysis["risk_score"],
                json.dumps(stored_analysis, ensure_ascii=False),
                json.dumps(analysis["links"], ensure_ascii=False),
                "saved" if save_content else "metadata_only",
            ),
        )
        db.commit()
        flash("اكتمل فحص الرسالة وحُفظ التقرير في السجل.", "success")
        return redirect(url_for("scans.report", scan_id=cursor.lastrowid))
    return render_template("scan.html")


@bp.route("/scans")
@login_required
def history():
    query = request.args.get("q", "").strip()
    result = request.args.get("result", "").strip()
    result_filter = result if result in RESULT_LABELS else ""
    rows = get_db().execute(
        """
        SELECT * FROM scans
        WHERE user_id = ?
          AND (? = '' OR subject LIKE ? OR sender_name LIKE ? OR sender_email LIKE ?)
          AND (? = '' OR result = ?)
        ORDER BY id DESC LIMIT 200
        """,
        (
            g_user_id(),
            query,
            f"%{query}%",
            f"%{query}%",
            f"%{query}%",
            result_filter,
            result_filter,
        ),
    ).fetchall()
    return render_template(
        "history.html",
        scans=rows,
        query=query,
        selected_result=result,
        result_labels=RESULT_LABELS,
        risk_labels=RISK_LABELS,
    )


@bp.route("/scans/<int:scan_id>")
@login_required
def report(scan_id):
    scan = owned_scan(scan_id)
    return render_template(
        "report.html",
        scan=scan,
        analysis=scan_payload(scan),
        content=decrypt_text(scan["content"]) if scan["content"] else None,
        result_labels=RESULT_LABELS,
        risk_labels=RISK_LABELS,
    )


@bp.route("/scans/<int:scan_id>/pdf")
@login_required
def download_pdf(scan_id):
    scan = owned_scan(scan_id)
    buffer = generate_report_pdf(scan, scan_payload(scan))
    return current_app.response_class(
        buffer.getvalue(),
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=cybera-report-{scan_id}.pdf"},
    )


@bp.post("/scans/<int:scan_id>/delete")
@login_required
def delete_scan(scan_id):
    owned_scan(scan_id)
    db = get_db()
    db.execute("DELETE FROM scans WHERE id = ? AND user_id = ?", (scan_id, g_user_id()))
    db.commit()
    flash("تم حذف التقرير من السجل.", "success")
    return redirect(url_for("scans.history"))


@bp.post("/scans/delete-all")
@login_required
def delete_all_scans():
    db = get_db()
    db.execute("DELETE FROM scans WHERE user_id = ?", (g_user_id(),))
    db.commit()
    flash("تم حذف سجل الفحوصات بالكامل.", "success")
    return redirect(url_for("scans.history"))


@bp.get("/scans/export")
@login_required
def export_scans():
    rows = get_db().execute(
        "SELECT * FROM scans WHERE user_id = ? ORDER BY id DESC", (g_user_id(),)
    ).fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["id", "date", "subject", "sender_name", "sender_email", "domain", "result", "risk_level", "risk_score", "links"])
    for row in rows:
        links = json.loads(row["links_json"])
        writer.writerow([
            row["id"],
            row["created_at"],
            csv_safe(row["subject"]),
            csv_safe(row["sender_name"]),
            csv_safe(row["sender_email"]),
            csv_safe(row["domain"]),
            RESULT_LABELS.get(row["result"], row["result"]),
            RISK_LABELS.get(row["risk_level"], row["risk_level"]),
            row["risk_score"],
            csv_safe(" | ".join(item.get("url", "") for item in links)),
        ])
    return current_app.response_class(
        "\ufeff" + output.getvalue(),
        content_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=cybera-scans.csv"},
    )


@bp.post("/scans/<int:scan_id>/rescan")
@login_required
def rescan(scan_id):
    scan = owned_scan(scan_id)
    if scan["content"] is None:
        flash("لا يمكن إعادة فحص المحتوى لأن حفظ نص الرسالة كان غير مفعّل. يمكنك فحصه مرة أخرى من صفحة الفحص.", "error")
        return redirect(url_for("scans.report", scan_id=scan_id))
    content = decrypt_text(scan["content"])
    if content is None:
        flash("تعذر فك تشفير نص الرسالة المحفوظ.", "error")
        return redirect(url_for("scans.report", scan_id=scan_id))
    analysis = scan_payload(scan)
    data = {
        "subject": scan["subject"],
        "sender_name": scan["sender_name"],
        "sender_email": scan["sender_email"],
        "body": content,
        "links": [item.get("url", "") for item in analysis.get("links", [])] or extract_urls(content),
        "attachments": analysis.get("attachments", []),
    }
    updated = analyze_email(data, ai_analysis=analyze_ai_text(content))
    stored_analysis = {key: value for key, value in updated.items() if key != "body"}
    db = get_db()
    db.execute(
        """
        UPDATE scans SET subject = ?, sender_name = ?, sender_email = ?, domain = ?,
            result = ?, risk_level = ?, risk_score = ?, analysis_json = ?, links_json = ?
        WHERE id = ? AND user_id = ?
        """,
        (
            updated["subject"], updated["sender_name"], updated["sender_email"], updated["domain"],
            updated["result"], updated["risk_level"], updated["risk_score"],
            json.dumps(stored_analysis, ensure_ascii=False),
            json.dumps(updated["links"], ensure_ascii=False),
            scan_id,
            g_user_id(),
        ),
    )
    db.commit()
    flash("تمت إعادة الفحص باستخدام المؤشرات المحلية.", "success")
    return redirect(url_for("scans.report", scan_id=scan_id))
