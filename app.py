import os
import io
import json
from functools import wraps
from datetime import datetime

from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file, abort
from sqlalchemy import func
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet

from config import Config
from extensions import db
from models import User, Scan
from detector import analyze_url

app = Flask(__name__)
app.config.from_object(Config)
db.init_app(app)

def current_user():
    uid = session.get("user_id")
    return db.session.get(User, uid) if uid else None

@app.context_processor
def inject_user():
    return {"logged_in_user": current_user()}

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            return redirect(url_for("login"))
        if not user.is_admin:
            abort(403)
        return fn(*args, **kwargs)
    return wrapper

@app.route("/")
def index():
    return redirect(url_for("dashboard") if current_user() else url_for("login"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if len(username) < 3 or len(password) < 8 or "@" not in email:
            flash("Use a username (3+ chars), valid email, and password (8+ chars).", "danger")
        elif User.query.filter((User.username == username) | (User.email == email)).first():
            flash("Username or email already exists.", "danger")
        else:
            user = User(username=username, email=email)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            flash("Account created. Please log in.", "success")
            return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        identity = request.form.get("identity", "").strip()
        password = request.form.get("password", "")
        user = User.query.filter(
            (User.username == identity) | (User.email == identity.lower())
        ).first()
        if user and user.check_password(password):
            session.clear()
            session["user_id"] = user.id
            flash("Welcome back.", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid username/email or password.", "danger")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))

@app.route("/dashboard", methods=["GET", "POST"])
@login_required
def dashboard():
    user = current_user()
    result = None
    if request.method == "POST":
        raw = request.form.get("url", "")
        try:
            result = analyze_url(raw)
            scan = Scan(
                user_id=user.id, url=result["url"], verdict=result["verdict"],
                score=result["score"], results_json=result["results"]
            )
            db.session.add(scan)
            db.session.commit()
            result["scan_id"] = scan.id
        except ValueError as exc:
            flash(str(exc), "danger")
        except Exception:
            app.logger.exception("Scan failed")
            flash("Could not complete the scan. Check the URL and try again.", "danger")
    recent = Scan.query.filter_by(user_id=user.id).order_by(Scan.created_at.desc()).limit(5).all()
    return render_template("dashboard.html", result=result, recent=recent)

@app.route("/history")
@login_required
def history():
    scans = Scan.query.filter_by(user_id=current_user().id).order_by(Scan.created_at.desc()).all()
    return render_template("history.html", scans=scans)

@app.route("/report/<int:scan_id>")
@login_required
def report(scan_id):
    scan = Scan.query.filter_by(id=scan_id, user_id=current_user().id).first_or_404()
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40)
    styles = getSampleStyleSheet()
    story = [
        Paragraph("Phishing URL Detection Report", styles["Title"]),
        Spacer(1, 12),
        Paragraph(f"<b>Scanned URL:</b> {scan.url}", styles["BodyText"]),
        Paragraph(f"<b>Verdict:</b> {scan.verdict}", styles["BodyText"]),
        Paragraph(f"<b>Risk score:</b> {scan.score}/100", styles["BodyText"]),
        Paragraph(f"<b>Scan time:</b> {scan.created_at.strftime('%Y-%m-%d %H:%M UTC')}", styles["BodyText"]),
        Spacer(1, 16)
    ]
    rows = [["Feature", "Status", "Details"]]
    for feature, data in scan.results_json.items():
        rows.append([feature, data[0], data[1]])
    table = Table(rows, colWidths=[115, 80, 280], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("GRID", (0,0), (-1,-1), 0.5, colors.grey),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("FONTSIZE", (0,0), (-1,-1), 8),
        ("PADDING", (0,0), (-1,-1), 7)
    ]))
    story.append(table)
    story += [Spacer(1, 16), Paragraph(
        "Educational assessment only. No automated scanner can guarantee that a website is safe.",
        styles["Italic"]
    )]
    doc.build(story)
    buffer.seek(0)
    return send_file(buffer, as_attachment=True, download_name=f"phishing_scan_{scan.id}.pdf", mimetype="application/pdf")

@app.route("/admin")
@login_required
@admin_required
def admin():
    total_users = User.query.count()
    total_scans = Scan.query.count()
    risky_scans = Scan.query.filter(Scan.verdict != "NO OBVIOUS THREATS FOUND").count()
    latest = Scan.query.order_by(Scan.created_at.desc()).limit(20).all()
    return render_template("admin.html", total_users=total_users, total_scans=total_scans,
                           risky_scans=risky_scans, latest=latest)

def seed_admin():
    username = os.getenv("ADMIN_USERNAME", "admin")
    email = os.getenv("ADMIN_EMAIL", "admin@example.com")
    password = os.getenv("ADMIN_PASSWORD", "ChangeThisAdminPassword123!")
    if not User.query.filter_by(username=username).first():
        user = User(username=username, email=email, is_admin=True)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        print(f"Admin account created: {username} (change the password immediately)")

with app.app_context():
    db.create_all()
    seed_admin()

if __name__ == "__main__":
    app.run(debug=True)
