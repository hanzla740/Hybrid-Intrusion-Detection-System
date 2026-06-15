from flask import Flask, render_template, jsonify, request, redirect, session, url_for
import sqlite3, pandas as pd, webbrowser
import subprocess
from functools import wraps
from db import init_db, add_default_user

app = Flask(__name__)
app.secret_key = "secret123"

init_db()
add_default_user()

flow_proc = None
detect_proc = None
attack_proc = None


def login_required(view_fn):
    @wraps(view_fn)
    def wrapper(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        return view_fn(*args, **kwargs)

    return wrapper


def api_login_required(view_fn):
    @wraps(view_fn)
    def wrapper(*args, **kwargs):
        if "user" not in session:
            return jsonify({"error": "Unauthorized"}), 401
        return view_fn(*args, **kwargs)

    return wrapper

# ---------- DB ----------
def get_data():
    conn = sqlite3.connect("logs/ids.db")
    df = pd.read_sql("SELECT * FROM logs ORDER BY id DESC", conn)
    conn.close()
    return df

def check_user(username, password):
    conn = sqlite3.connect("logs/ids.db")
    c = conn.cursor()
    c.execute("SELECT * FROM users WHERE username=? AND password=?", (username, password))
    user = c.fetchone()
    conn.close()
    return user

# ---------- LOGIN ----------
@app.route("/login", methods=["GET","POST"])
def login():
    if "user" in session:
        return redirect(url_for("index"))

    error = None
    if request.method == "POST":
        username = request.form.get("user", "").strip()
        password = request.form.get("pass", "")

        if not username or not password:
            error = "Please enter both username and password."
        elif check_user(username, password):
            session["user"] = username
            return redirect(url_for("index"))
        else:
            error = "Invalid credentials. Try again."

    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("login"))

@app.route("/")
@login_required
def index():
    return render_template("index.html", user=session.get("user"))

# ---------- IDS CONTROL ----------
@app.route("/start_ids")
@api_login_required
def start_ids():
    global flow_proc, detect_proc

    if not flow_proc:
        flow_proc = subprocess.Popen(["python", "flow_live.py"])
    if not detect_proc:
        detect_proc = subprocess.Popen(["python", "detect.py"])

    return "IDS STARTED"

@app.route("/stop_ids")
@api_login_required
def stop_ids():
    global flow_proc, detect_proc

    if flow_proc:
        flow_proc.terminate()
        flow_proc = None

    if detect_proc:
        detect_proc.terminate()
        detect_proc = None

    return "IDS STOPPED"

# ---------- ATTACK ----------
@app.route("/start_attack")
@api_login_required
def start_attack():
    global attack_proc

    attack_proc = subprocess.Popen([
        "wsl",
        "sudo hping3 -S -p 80 --flood 192.168.1.36"
    ])

    return "ATTACK STARTED"

@app.route("/stop_attack")
@api_login_required
def stop_attack():
    global attack_proc

    if attack_proc:
        attack_proc.terminate()
        attack_proc = None

    return "ATTACK STOPPED"

# ---------- API ----------
@app.route("/api/data")
@api_login_required
def api_data():
    df = get_data()
    statuses = df["status"].fillna("").str.upper()

    # Treat learning-normal as normal and anomaly as suspicious/attack traffic.
    normal_mask = statuses.str.contains("NORMAL")
    attack_mask = statuses.str.contains("ATTACK|ANOMALY")

    total = len(df)
    attacks = int(attack_mask.sum())
    normal = int(normal_mask.sum())

    logs = df.to_dict(orient="records")

    return jsonify({
        "total": total,
        "attacks": attacks,
        "normal": normal,
        "logs": logs
    })

@app.route("/api/timeseries")
@api_login_required
def timeseries():
    df = get_data().iloc[::-1].reset_index(drop=True)
    if df.empty:
        return jsonify({"times": [], "attacks": [], "normal": []})

    statuses = df["status"].fillna("").str.upper()

    return jsonify({
        "times": df["time"].astype(str).str[-8:].tolist(),
        "attacks": [1 if ("ATTACK" in s or "ANOMALY" in s) else 0 for s in statuses],
        "normal": [1 if "NORMAL" in s else 0 for s in statuses],
    })

# ---------- RUN ----------
if __name__ == "__main__":
    webbrowser.open("http://127.0.0.1:5000/login")
    app.run(debug=True)