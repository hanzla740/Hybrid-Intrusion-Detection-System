import sqlite3

def init_db():
    conn = sqlite3.connect("logs/ids.db")
    c = conn.cursor()

    c.execute("""
    CREATE TABLE IF NOT EXISTS logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        time TEXT,
        status TEXT,
        severity TEXT
    )
    """)

    c.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT
    )
    """)

    conn.commit()
    conn.close()

def add_default_user():
    conn = sqlite3.connect("logs/ids.db")
    c = conn.cursor()

    c.execute("INSERT OR IGNORE INTO users (username,password) VALUES ('admin','admin')")

    conn.commit()
    conn.close()