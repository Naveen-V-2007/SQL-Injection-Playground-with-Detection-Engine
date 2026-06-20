"""
database.py
Create and seed the application and logs SQLite databases.

This module provides two explicit initialization functions:
- init_app_db()   -> creates and seeds `app.db` with `users` and `products`
- init_logs_db()  -> creates the `logs.db` database with an `attempts` table

We avoid accidental double-insert by clearing seeded tables before reinserting
so running this module repeatedly produces the same seeded state. All tables
are created with CREATE TABLE IF NOT EXISTS for idempotency.

Use: run this file directly to initialize both databases.
"""

import sqlite3
import os
from datetime import datetime

# Paths for the database files (in the project root). Using relative names is
# simple and keeps the example self-contained.
APP_DB = os.path.join(os.path.dirname(__file__), "app.db")
LOGS_DB = os.path.join(os.path.dirname(__file__), "logs.db")


def init_app_db():
    """Initialize the application database (`app.db`).

    This creates two tables:
    - users (id, username, password, role)
    - products (id, name, description, price)

    Both tables are created if they don't already exist. Any existing rows in
    these tables are deleted so re-running this function will reset the seed
    data to a known state (useful for demos and tests).
    """
    conn = sqlite3.connect(APP_DB)
    c = conn.cursor()

    # Create users table. Passwords are stored in plaintext here intentionally
    # to keep the playground simple and obvious — do NOT do this in real apps.
    c.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL,
        role TEXT NOT NULL
    )
    """)

    # Create products table with a description column for richer search demo.
    c.execute("""
    CREATE TABLE IF NOT EXISTS products (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT,
        price REAL
    )
    """)

    # Ensure the products table has the `description` column. If the table
    # already existed from an earlier version of this project it might lack
    # this column; SQLite allows adding columns via ALTER TABLE.
    c.execute("PRAGMA table_info(products)")
    cols = [row[1] for row in c.fetchall()]
    if "description" not in cols:
        c.execute("ALTER TABLE products ADD COLUMN description TEXT")

    # Clear existing seeded data to produce deterministic demo state.
    c.execute("DELETE FROM users")
    c.execute("DELETE FROM products")

    # Insert seeded users. These are intentionally simple for the playground.
    users = [
        (1, "admin", "admin123", "admin"),
        (2, "naveen", "mypassword", "user"),
        (3, "guest", "guest123", "user"),
    ]
    c.executemany("INSERT INTO users (id, username, password, role) VALUES (?,?,?,?)", users)

    # Insert seeded products for search demonstrations. Include descriptions to
    # make UNION-based and result inspection attacks more interesting.
    products = [
        (1, "Laptop", "14 inch laptop with 8GB RAM", 45000.00),
        (2, "Wireless Mouse", "Ergonomic wireless mouse", 500.00),
        (3, "Mechanical Keyboard", "RGB mechanical keyboard", 3500.00),
        (4, "USB-C Hub", "Multiport hub with HDMI and Ethernet", 1999.00),
    ]
    c.executemany("INSERT INTO products (id, name, description, price) VALUES (?,?,?,?)", products)

    conn.commit()
    conn.close()
    print(f"[+] Initialized {APP_DB} with seeded users and products")


def init_logs_db():
    """Initialize the detection logs database (`logs.db`).

    The attempts table stores each observed input along with metadata used to
    teach and visualize detection results.
    """
    conn = sqlite3.connect(LOGS_DB)
    c = conn.cursor()

    c.execute("""
    CREATE TABLE IF NOT EXISTS attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        ip TEXT,
        route TEXT,
        payload TEXT,
        is_sqli INTEGER,
        risk_level TEXT,
        matched_patterns TEXT,
        attack_types TEXT,
        was_blocked INTEGER
    )
    """)

    # We DO NOT delete logs on each run by default because logs are useful for
    # learning over time. If you prefer a fresh start uncomment the DELETE.
    # c.execute("DELETE FROM attempts")

    conn.commit()
    conn.close()
    print(f"[+] Initialized {LOGS_DB} for detection logs")


if __name__ == "__main__":
    # If executed directly, initialize both databases so the playground is
    # ready to run. This is convenient during development and for demos.
    init_app_db()
    init_logs_db()
