"""
app.py - Flask web application for the SQLi Playground

This file implements vulnerable and safe routes for login and a vulnerable
search endpoint. It integrates the detector and logger so every input is
analyzed and recorded for educational purposes.

Important: vulnerable routes intentionally build SQL queries using Python
string formatting to demonstrate SQL injection. DO NOT use these patterns in
production code.
"""

from flask import Flask, render_template, request, g
import sqlite3
import time
import os

# Local modules we implemented as part of the playground
import detector
import logger as logmod
import database

app = Flask(__name__)

# Ensure databases exist when the app starts. This is safe to call multiple
# times because the init functions use CREATE TABLE IF NOT EXISTS.
database.init_app_db()
database.init_logs_db()

# Database helper using Flask's `g` to store the connection for the request
def get_db():
    """Return a sqlite3 connection bound to the Flask `g` object.

    Using `g` ensures the connection is reused during a single request and
    properly closed after the request finishes.
    """
    if "db" not in g:
        db_path = os.path.join(os.path.dirname(__file__), "app.db")
        g.db = sqlite3.connect(db_path)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    """Close the DB connection stored in `g` at the end of the request."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


@app.route("/")
def index():
    """Render a friendly landing page (server-rendered template).

    We switched from returning a raw HTML string to rendering a Jinja2
    template so the homepage can be styled and maintained independently.
    """
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login_vulnerable():
    """VULNERABLE login route intentionally using f-strings to build SQL.

    The detector runs against the combined username+password before the
    query executes and the attempt is logged. This route does NOT block the
    request — it exists so learners can see live SQLi effects.
    """
    error = None

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # Combine inputs for detection — attackers may spread payloads across
        # multiple fields; analyzing the combined string increases detection
        # coverage for demo purposes.
        combined = f"{username} {password}"
        detection = detector.detect_sqli(combined)

        # Log the attempt (we're not blocking vulnerable route attempts)
        client_ip = request.remote_addr or "127.0.0.1"
        logmod.log_attempt(client_ip, "/login", combined, detection, was_blocked=False)

        # Build a vulnerable query using direct string interpolation. This is
        # intentionally insecure and demonstrates why parameterization is
        # necessary.
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
        print("[VULN QUERY]", query)

        db = get_db()
        start = time.time()
        try:
            user = db.execute(query).fetchone()
        except Exception as e:
            # Record DB error for teaching purposes
            db_err = detector.detect_db_error(e)
            print("[DB ERROR]", db_err)
            error = f"Database error: {db_err['error_message']}"
            user = None
        end = time.time()

        elapsed, is_slow = detector.check_timing(start, end)
        if is_slow:
            print(f"[SLOW QUERY] {elapsed:.2f}s exceeded threshold")

        if user:
            return f"Welcome {user['username']}! Role: {user['role']}"
        else:
            error = error or "Invalid credentials"

    return render_template("login.html", error=error)


@app.route("/login-safe", methods=["GET", "POST"])
def login_safe():
    """SAFE login route using parameterized queries.

    Even though we still run the detector and log attempts (to compare with
    the vulnerable route), this endpoint uses parameterized queries which
    prevent SQL injection from succeeding.
    """
    error = None

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        combined = f"{username} {password}"
        detection = detector.detect_sqli(combined)

        client_ip = request.remote_addr or "127.0.0.1"
        # We mark was_blocked=True for the safe route to indicate intention
        # that parameterized queries are protecting the application.
        logmod.log_attempt(client_ip, "/login-safe", combined, detection, was_blocked=True)

        db = get_db()
        query = "SELECT * FROM users WHERE username = ? AND password = ?"
        print("[SAFE QUERY] parameterized ->", query)
        start = time.time()
        try:
            user = db.execute(query, (username, password)).fetchone()
        except Exception as e:
            db_err = detector.detect_db_error(e)
            print("[DB ERROR SAFE]", db_err)
            error = f"Database error: {db_err['error_message']}"
            user = None
        end = time.time()

        elapsed, is_slow = detector.check_timing(start, end)
        if user:
            return f"Welcome {user['username']}! Role: {user['role']}"
        else:
            error = error or "Invalid credentials"

    return render_template("login_safe.html", error=error)


@app.route("/search")
def search():
    """VULNERABLE search endpoint that uses LIKE with f-string insertion.

    The raw SQL executed is displayed on the page for educational purposes so
    students can see how input affects the query. We also detect and log
    suspicious inputs.
    """
    q = request.args.get("q", "")
    detection = detector.detect_sqli(q)
    client_ip = request.remote_addr or "127.0.0.1"
    logmod.log_attempt(client_ip, "/search", q, detection, was_blocked=False)

    # Build a vulnerable query string (intentionally insecure)
    raw_sql = f"SELECT id, name, description, price FROM products WHERE name LIKE '%{q}%' OR description LIKE '%{q}%'"
    print("[SEARCH QUERY]", raw_sql)

    db = get_db()
    results = []
    error = None
    try:
        cur = db.execute(raw_sql)
        # FETCH ALL as list of dict-like rows
        rows = cur.fetchall()
        results = [dict(r) for r in rows]
    except Exception as e:
        db_err = detector.detect_db_error(e)
        print("[SEARCH DB ERROR]", db_err)
        error = db_err['error_message']

    return render_template("search.html", query=q, raw_sql=raw_sql, results=results, error=error)


@app.route("/dashboard")
def dashboard():
    """Show recent detection logs and summary stats.

    This page auto-refreshes so learners can watch logs appear as they run
    payloads against the vulnerable endpoints.
    """
    recent = logmod.get_recent_logs(limit=100)
    stats = logmod.get_log_stats()
    return render_template("dashboard.html", logs=recent, stats=stats)


if __name__ == "__main__":
    # When run directly, start Flask's development server. Debug is enabled
    # for convenience during learning — do not enable debug in production.
    app.run(debug=True)