import hmac
import re
import sqlite3

from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db
from .security import check_rate_limit, deliver_action_email, hash_token, login_required, read_token


bp = Blueprint("auth", __name__)
EMAIL_PATTERN = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


def password_error(password, confirmation):
    if len(password) < 8:
        return "كلمة المرور يجب أن تكون 8 أحرف على الأقل."
    if not re.search(r"[A-Za-z\u0600-\u06FF]", password) or not re.search(r"\d", password):
        return "كلمة المرور يجب أن تحتوي على حرف ورقم."
    if password != confirmation:
        return "كلمتا المرور غير متطابقتين."
    return None


def find_user_by_email(email):
    return get_db().execute("SELECT * FROM users WHERE LOWER(email) = ?", (email.strip().lower(),)).fetchone()


@bp.route("/signup", methods=["GET", "POST"])
def signup():
    if g.get("user"):
        return redirect(url_for("scans.dashboard"))
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirmation = request.form.get("confirm_password", "")
        if not check_rate_limit(f"signup:{request.remote_addr}:{email}", limit=5, window_seconds=60):
            abort(429)
        error = None
        if len(name) < 2:
            error = "الاسم الكامل مطلوب."
        elif not EMAIL_PATTERN.match(email):
            error = "بريد إلكتروني غير صالح."
        else:
            error = password_error(password, confirmation)
        if error:
            flash(error, "error")
            return render_template("signup.html", name=name, email=email), 400
        db = get_db()
        try:
            cursor = db.execute(
                "INSERT INTO users (name, email, password_hash, verified) VALUES (?, ?, ?, 0)",
                (name, email, generate_password_hash(password)),
            )
            db.commit()
        except sqlite3.IntegrityError:
            flash("هذا البريد مسجل بالفعل.", "error")
            return render_template("signup.html", name=name, email=email), 400
        user = db.execute("SELECT * FROM users WHERE id = ?", (cursor.lastrowid,)).fetchone()
        deliver_action_email(user, "verify")
        flash("تم إنشاء الحساب. أكّد بريدك قبل تسجيل الدخول.", "success")
        return redirect(url_for("auth.login"))
    return render_template("signup.html")


@bp.route("/verify/<token>")
def verify_email(token):
    user_id = read_token(token, "verify", 86400)
    if user_id is None:
        flash("رابط التحقق غير صالح أو منتهي الصلاحية.", "error")
        return redirect(url_for("auth.login"))
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    stored = user["verification_token_hash"] if user else None
    if not user or not stored or not hmac.compare_digest(stored, hash_token(token)):
        flash("رابط التحقق غير صالح أو تم استخدامه.", "error")
        return redirect(url_for("auth.login"))
    db.execute("UPDATE users SET verified = 1, verification_token_hash = NULL WHERE id = ?", (user_id,))
    db.commit()
    flash("تم تفعيل البريد بنجاح. يمكنك الآن تسجيل الدخول.", "success")
    return redirect(url_for("auth.login"))


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.get("user"):
        return redirect(url_for("scans.dashboard"))
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not check_rate_limit(f"login:{request.remote_addr}:{email}", limit=5, window_seconds=60):
            abort(429)
        user = find_user_by_email(email)
        if not user or not check_password_hash(user["password_hash"], password):
            flash("البريد أو كلمة المرور غير صحيحة.", "error")
            return render_template("login.html", email=email), 400
        if not user["verified"]:
            flash("يجب تفعيل البريد الإلكتروني أولًا.", "error")
            return render_template("login.html", email=email), 403
        session.clear()
        session["user_id"] = user["id"]
        session["session_version"] = user["session_version"]
        session.permanent = True
        db = get_db()
        db.execute("UPDATE users SET last_login_at = CURRENT_TIMESTAMP WHERE id = ?", (user["id"],))
        db.commit()
        return redirect(url_for("scans.dashboard"))
    return render_template("login.html")


@bp.post("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("index"))


@bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        if not check_rate_limit(f"forgot:{request.remote_addr}:{email}", limit=3, window_seconds=60):
            abort(429)
        user = find_user_by_email(email)
        if user:
            deliver_action_email(user, "reset", generic=True)
        else:
            flash("إذا كان الحساب موجودًا، فسيصلك رابط استعادة كلمة المرور.", "info")
        return redirect(url_for("auth.login"))
    return render_template("forgot_password.html")


@bp.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    user_id = read_token(token, "reset", 3600)
    if user_id is None:
        flash("رابط الاستعادة غير صالح أو منتهي الصلاحية.", "error")
        return redirect(url_for("auth.forgot_password"))
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    stored = user["reset_token_hash"] if user else None
    if not user or not stored or not hmac.compare_digest(stored, hash_token(token)):
        flash("رابط الاستعادة غير صالح أو تم استخدامه.", "error")
        return redirect(url_for("auth.forgot_password"))
    if request.method == "POST":
        if not check_rate_limit(f"reset:{user_id}", limit=5, window_seconds=60):
            abort(429)
        password = request.form.get("password", "")
        confirmation = request.form.get("confirm_password", "")
        error = password_error(password, confirmation)
        if error:
            flash(error, "error")
            return render_template("reset_password.html", token=token), 400
        db.execute(
            "UPDATE users SET password_hash = ?, reset_token_hash = NULL, session_version = session_version + 1 WHERE id = ?",
            (generate_password_hash(password), user_id),
        )
        db.commit()
        session.clear()
        flash("تم تغيير كلمة المرور. سجل الدخول بالمستجد.", "success")
        return redirect(url_for("auth.login"))
    return render_template("reset_password.html", token=token)


@bp.post("/verification/resend")
def resend_verification():
    email = request.form.get("email", "").strip().lower()
    if not check_rate_limit(f"resend:{request.remote_addr}:{email}", limit=3, window_seconds=60):
        abort(429)
    user = find_user_by_email(email)
    if user and not user["verified"]:
        deliver_action_email(user, "verify", generic=True)
    else:
        flash("إذا كان الحساب موجودًا وغير مفعّل، فسيصلك رابط جديد.", "info")
    return redirect(url_for("auth.login"))


@bp.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        if len(name) < 2 or not EMAIL_PATTERN.match(email):
            flash("يرجى إدخال اسم وبريد إلكتروني صالحين.", "error")
            return render_template("settings.html", user=g.user), 400
        db = get_db()
        existing = find_user_by_email(email)
        if existing and existing["id"] != g.user["id"]:
            flash("هذا البريد مستخدم لحساب آخر.", "error")
            return render_template("settings.html", user=g.user), 400
        email_changed = email != g.user["email"]
        db.execute(
            "UPDATE users SET name = ?, email = ?, verified = ?, verification_token_hash = NULL, reset_token_hash = NULL, session_version = ? WHERE id = ?",
            (
                name,
                email,
                0 if email_changed else g.user["verified"],
                g.user["session_version"] + 1 if email_changed else g.user["session_version"],
                g.user["id"],
            ),
        )
        db.commit()
        if email_changed:
            user = db.execute("SELECT * FROM users WHERE id = ?", (g.user["id"],)).fetchone()
            session.clear()
            deliver_action_email(user, "verify")
            flash("تم تحديث البيانات. أكّد البريد الجديد قبل تسجيل الدخول.", "success")
            return redirect(url_for("auth.login"))
        flash("تم حفظ بيانات الحساب.", "success")
        return redirect(url_for("auth.settings"))
    return render_template("settings.html", user=g.user)


@bp.post("/settings/delete")
@login_required
def delete_account():
    password = request.form.get("password", "")
    if not check_password_hash(g.user["password_hash"], password):
        flash("كلمة المرور غير صحيحة؛ لم يتم حذف الحساب.", "error")
        return redirect(url_for("auth.settings"))
    db = get_db()
    db.execute("DELETE FROM users WHERE id = ?", (g.user["id"],))
    db.commit()
    session.clear()
    flash("تم حذف الحساب وجميع عمليات الفحص المرتبطة به.", "success")
    return redirect(url_for("index"))
