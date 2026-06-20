# SQL Injection Playground with Detection Engine

This repository contains an educational web application that demonstrates
SQL injection vulnerabilities, a simple signature-based detection engine,
and the proper defense using parameterized queries. It is intended for
learning and experimentation in an isolated development environment.

## Purpose

The project is an instructional tool that lets learners:

- Explore how SQL injection attacks work against vulnerable code.
- See a lightweight detection engine flag suspicious inputs with a
  weighted risk score.
- Compare vulnerable endpoints with safe, parameterized query versions.
- Observe logged attempts in a lightweight dashboard and run automated
  payloads with the included tester script.

## Tech Stack

- Python 3.x
- Flask (web framework)
- SQLite (embedded database)

## Project Structure

- `app.py` - Main Flask application with vulnerable and safe routes
- `database.py` - Database initialization and seeding (app.db and logs.db)
- `detector.py` - Signature-based SQLi detection engine
- `logger.py` - Logging layer that records detection events to logs.db
- `tester.py` - Automated script to send test payloads to the app
- `templates/` - Jinja2 HTML templates (login, login_safe, search, dashboard, index)
- `requirements.txt` - Python dependencies

## Features

- Vulnerable login route that concatenates user input directly into SQL
- Safe login route using parameterized queries (prevents SQL injection)
- Vulnerable search route demonstrating how UNION or tautologies can extract or alter results
- Signature-based detection engine that assigns weights and risk levels
- Logging dashboard that displays recent attempts and summary stats
- `tester.py` to automate attack demonstrations and measure effects

## Setup Instructions

1. Clone the repository:

```bash
git clone <your-repo-url>
cd elevate-labs-project-1
```

2. Create and activate a virtual environment (recommended):

```bash
python3 -m venv .venv
source .venv/bin/activate
```

3. Install dependencies:

```bash
pip install -r requirements.txt
```

4. Initialize the databases (this will create `app.db` and `logs.db`):

```bash
python3 database.py
```

5. Run the Flask application:

```bash
python3 app.py
```

6. Open your browser and visit: http://127.0.0.1:5000

## Running the Automated Tester

While the Flask app is running in one terminal, open another terminal (with
the virtualenv activated) and run:

```bash
python3 tester.py
```

The tester will POST a series of payloads to both `/login` (vulnerable)
and `/login-safe` (parameterized), print a table of results, and show a
summary of bypasses and response times.

## What I Learned

- SQL injection basics: how untrusted input can alter SQL semantics.
- Detection vs prevention: signature-based detection can flag suspicious
  inputs but cannot reliably prevent attacks or eliminate false positives.
- Signature limitations: heuristics are useful for teaching but produce
  false positives (e.g. names with apostrophes) and can be evaded.
- Parameterized queries (prepared statements) are the correct defense —
  they prevent input from being interpreted as SQL.
- Defense-in-depth: detection, input validation, least privilege, and
  safe coding practices should all work together in a secure system.

## Disclaimer

This application is intentionally vulnerable for educational purposes only.
Do NOT deploy it to a public-facing server or use real user data. Use it
only in isolated, controlled development environments.

