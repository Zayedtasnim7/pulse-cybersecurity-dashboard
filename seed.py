from werkzeug.security import generate_password_hash
from app import app
from extensions import db
from models import User, SecurityEvent

with app.app_context():
    db.create_all()

    if not User.query.filter_by(username="admin").first():
        admin = User(
            username="admin",
            password_hash=generate_password_hash("admin123"),
            role="Security Analyst"
        )
        db.session.add(admin)

    sample_events = [
        SecurityEvent(event_type="SUCCESSFUL_LOGIN", username="admin", ip_address="127.0.0.1", location="Localhost", severity="LOW", risk_score=15, description="Admin user logged in successfully."),
        SecurityEvent(event_type="FAILED_LOGIN", username="admin", ip_address="192.168.1.44", location="Houston, TX", severity="HIGH", risk_score=70, description="Failed login attempt detected."),
        SecurityEvent(event_type="BRUTE_FORCE", username="root", ip_address="45.83.21.9", location="Unknown", severity="CRITICAL", risk_score=96, description="Multiple rapid login attempts detected from external IP."),
        SecurityEvent(event_type="SYSTEM_SCAN", username="system", ip_address="10.0.0.5", location="Internal Network", severity="LOW", risk_score=25, description="Routine internal system scan completed."),
        SecurityEvent(event_type="PRIVILEGE_ESCALATION", username="guest", ip_address="172.16.8.12", location="Internal Network", severity="HIGH", risk_score=82, description="User attempted to access restricted admin resource.")
    ]

    if SecurityEvent.query.count() == 0:
        db.session.add_all(sample_events)

    db.session.commit()

    print("Seed complete.")
    print("Login: admin / admin123")