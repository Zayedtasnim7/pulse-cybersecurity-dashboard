from datetime import datetime, timedelta
from models import SecurityEvent


def detect_login_risk(username, ip_address):
    recent_window = datetime.utcnow() - timedelta(minutes=10)

    failed_attempts = SecurityEvent.query.filter(
        SecurityEvent.username == username,
        SecurityEvent.ip_address == ip_address,
        SecurityEvent.event_type == "FAILED_LOGIN",
        SecurityEvent.created_at >= recent_window
    ).count()

    if failed_attempts >= 5:
        return "CRITICAL", 95, "Brute-force attack detected: 5+ failed login attempts in 10 minutes."

    if failed_attempts >= 3:
        return "HIGH", 75, "Suspicious login pattern detected: multiple failed attempts from one IP."

    return "LOW", 20, "Failed login attempt recorded."


def classify_event(event_type):
    if event_type in ["BRUTE_FORCE", "ADMIN_LOGIN_FAILURE", "MALWARE_ALERT"]:
        return "CRITICAL", 95

    if event_type in ["FAILED_LOGIN", "SUSPICIOUS_IP", "PRIVILEGE_ESCALATION"]:
        return "HIGH", 75

    if event_type in ["SUCCESSFUL_LOGIN", "SYSTEM_SCAN", "USER_ACTIVITY"]:
        return "LOW", 20

    return "LOW", 10