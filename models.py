from datetime import datetime
from extensions import db


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(50), default="Security Analyst")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class SecurityEvent(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    event_type = db.Column(db.String(80), nullable=False)
    username = db.Column(db.String(80), nullable=True)
    ip_address = db.Column(db.String(80), nullable=False)
    device = db.Column(db.String(255), nullable=True)
    location = db.Column(db.String(120), default="Unknown")
    severity = db.Column(db.String(20), default="LOW")
    risk_score = db.Column(db.Integer, default=10)
    status = db.Column(db.String(40), default="OPEN")
    description = db.Column(db.Text, nullable=False)
    source = db.Column(db.String(80), default="PULSE")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)