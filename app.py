from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from werkzeug.security import check_password_hash
from extensions import db
from models import User, SecurityEvent
from detection import detect_login_risk, classify_event

app = Flask(__name__)

app.secret_key = "pulse-super-secret-key-change-later"

app.config["SQLALCHEMY_DATABASE_URI"] = "postgresql://postgres:Taz123%23z@localhost/pulse_db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db.init_app(app)


def get_client_ip():
    return request.headers.get("X-Forwarded-For", request.remote_addr)


def log_event(event_type, username, ip_address, device, severity, risk_score, description, location="Unknown", source="PULSE"):
    event = SecurityEvent(
        event_type=event_type,
        username=username,
        ip_address=ip_address,
        device=device,
        location=location,
        severity=severity,
        risk_score=risk_score,
        description=description,
        source=source
    )
    db.session.add(event)
    db.session.commit()
    return event


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        ip_address = get_client_ip()
        device = request.headers.get("User-Agent")

        user = User.query.filter_by(username=username).first()

        if user and check_password_hash(user.password_hash, password):
            session["user_id"] = user.id
            session["username"] = user.username
            session["role"] = user.role

            log_event(
                "SUCCESSFUL_LOGIN",
                username,
                ip_address,
                device,
                "LOW",
                15,
                "User authenticated successfully.",
                "Localhost"
            )

            return redirect(url_for("dashboard"))

        severity, risk_score, description = detect_login_risk(username, ip_address)

        log_event(
            "FAILED_LOGIN",
            username,
            ip_address,
            device,
            severity,
            risk_score,
            description,
            "Localhost"
        )

        flash("Invalid username or password.", "danger")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))

    total_events = SecurityEvent.query.count()
    failed_logins = SecurityEvent.query.filter_by(event_type="FAILED_LOGIN").count()
    successful_logins = SecurityEvent.query.filter_by(event_type="SUCCESSFUL_LOGIN").count()
    critical_alerts = SecurityEvent.query.filter_by(severity="CRITICAL").count()
    high_alerts = SecurityEvent.query.filter_by(severity="HIGH").count()

    avg_risk = db.session.query(db.func.avg(SecurityEvent.risk_score)).scalar()
    avg_risk = round(avg_risk or 0, 1)

    recent_events = SecurityEvent.query.order_by(SecurityEvent.created_at.desc()).limit(8).all()

    severity_counts = {
        "LOW": SecurityEvent.query.filter_by(severity="LOW").count(),
        "HIGH": SecurityEvent.query.filter_by(severity="HIGH").count(),
        "CRITICAL": SecurityEvent.query.filter_by(severity="CRITICAL").count()
    }

    event_type_counts = {
        "Successful": successful_logins,
        "Failed": failed_logins,
        "Critical": critical_alerts,
        "High": high_alerts
    }

    return render_template(
        "dashboard.html",
        total_events=total_events,
        failed_logins=failed_logins,
        successful_logins=successful_logins,
        critical_alerts=critical_alerts,
        high_alerts=high_alerts,
        avg_risk=avg_risk,
        recent_events=recent_events,
        severity_counts=severity_counts,
        event_type_counts=event_type_counts
    )


@app.route("/events")
def events():
    if "user_id" not in session:
        return redirect(url_for("login"))

    severity = request.args.get("severity", "")
    search = request.args.get("search", "")

    query = SecurityEvent.query

    if severity:
        query = query.filter_by(severity=severity)

    if search:
        query = query.filter(
            db.or_(
                SecurityEvent.username.ilike(f"%{search}%"),
                SecurityEvent.ip_address.ilike(f"%{search}%"),
                SecurityEvent.event_type.ilike(f"%{search}%"),
                SecurityEvent.description.ilike(f"%{search}%")
            )
        )

    all_events = query.order_by(SecurityEvent.created_at.desc()).all()

    return render_template("events.html", events=all_events, severity=severity, search=search)


@app.route("/simulator", methods=["GET", "POST"])
def simulator():
    if "user_id" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        event_type = request.form.get("event_type")
        username = request.form.get("username") or "unknown"
        ip_address = request.form.get("ip_address") or "192.168.1.100"
        location = request.form.get("location") or "Unknown"
        device = request.headers.get("User-Agent")

        severity, risk_score = classify_event(event_type)

        descriptions = {
            "BRUTE_FORCE": "Simulated brute-force attack generated by the PULSE attack simulator.",
            "SUSPICIOUS_IP": "Suspicious IP attempted to interact with the system.",
            "PRIVILEGE_ESCALATION": "User attempted to access elevated permissions.",
            "MALWARE_ALERT": "Potential malware behavior detected in simulated system activity.",
            "SYSTEM_SCAN": "Internal scan activity detected.",
            "FAILED_LOGIN": "Simulated failed login attempt."
        }

        log_event(
            event_type,
            username,
            ip_address,
            device,
            severity,
            risk_score,
            descriptions.get(event_type, "Simulated event generated."),
            location,
            "Attack Simulator"
        )

        flash("Simulated security event created.", "success")
        return redirect(url_for("dashboard"))

    return render_template("simulator.html")


@app.route("/api/metrics")
def api_metrics():
    data = {
        "total_events": SecurityEvent.query.count(),
        "critical_alerts": SecurityEvent.query.filter_by(severity="CRITICAL").count(),
        "high_alerts": SecurityEvent.query.filter_by(severity="HIGH").count(),
        "failed_logins": SecurityEvent.query.filter_by(event_type="FAILED_LOGIN").count(),
        "successful_logins": SecurityEvent.query.filter_by(event_type="SUCCESSFUL_LOGIN").count()
    }
    return jsonify(data)


@app.route("/api/events")
def api_events():
    events = SecurityEvent.query.order_by(SecurityEvent.created_at.desc()).limit(50).all()

    data = []
    for event in events:
        data.append({
            "id": event.id,
            "type": event.event_type,
            "username": event.username,
            "ip": event.ip_address,
            "location": event.location,
            "severity": event.severity,
            "risk_score": event.risk_score,
            "description": event.description,
            "source": event.source,
            "created_at": event.created_at.strftime("%Y-%m-%d %H:%M:%S")
        })

    return jsonify(data)


with app.app_context():
    db.create_all()


if __name__ == "__main__":
    app.run(debug=True)