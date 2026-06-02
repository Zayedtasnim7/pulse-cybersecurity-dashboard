# PULSE — Cybersecurity Intelligence Dashboard

PULSE is a Flask-based cybersecurity intelligence dashboard that simulates how a security team monitors suspicious system activity. The application allows an analyst to log in, generate simulated attack events, store them in a database, classify severity, calculate risk scores, and review activity through a live dashboard and event log.

## Project Purpose

Companies need to detect suspicious behavior early before it becomes a serious security issue. PULSE demonstrates how login activity and simulated security events can be collected, analyzed, scored, and displayed for investigation.

## Features

- Secure analyst login
- Dashboard with live security metrics
- Attack simulator for generating test events
- Database-backed event logging
- Risk scoring system
- Severity classification: LOW, HIGH, CRITICAL
- Event investigation console
- Charts for security event analysis
- Logout/session flow

## Tech Stack

- Python
- Flask
- SQLAlchemy
- HTML
- CSS
- JavaScript
- Chart.js
- SQLite/PostgreSQL-ready structure

## How It Works

1. An analyst logs into the platform.
2. The system records successful and failed login activity.
3. The attack simulator generates realistic security events.
4. Events are stored in the database.
5. The detection logic assigns severity and risk scores.
6. The dashboard updates with event counts, alerts, charts, and recent activity.
7. The event log allows the analyst to search, filter, and review security events.

## Why This Project Matters

PULSE shows the foundation of a Security Operations Center dashboard. It connects backend development, databases, cybersecurity logic, risk scoring, and data visualization into one practical full-stack project.

## Demo Login

Username: `admin`  
Password: `admin123`

## Project Status

Completed local prototype. Deployment-ready for a public live demo.
