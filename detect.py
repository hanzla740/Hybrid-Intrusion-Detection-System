import pandas as pd
import joblib
import time
from datetime import datetime
import sqlite3
import os
from sklearn.ensemble import IsolationForest
import numpy as np

scaler = joblib.load("model/scaler.pkl")

# Train once on initial data
model = IsolationForest(contamination=0.005)
trained = False

# baseline tracking
baseline_rates = []
BASELINE_SIZE = 20  # first 5 cycles used as normal baseline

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
conn.commit()

print("Detection engine started...")

while True:
    try:
        if not os.path.exists("data/live.csv"):
            time.sleep(2)
            continue

        df = pd.read_csv("data/live.csv")
        if df.empty:
            time.sleep(2)
            continue

        flow_rate = df["Flow Bytes/s"].median()

        X = scaler.transform(df)

        # -------- BASELINE COLLECTION --------
        if len(baseline_rates) < BASELINE_SIZE:
            baseline_rates.append(flow_rate)
            status = "NORMAL (learning)"
            severity = "LOW"

        else:
            # -------- TRAIN AI ONCE --------
            if not trained:
                model.fit(X)
                trained = True
                print("AI trained on baseline")

            preds = model.predict(X)

            # dynamic threshold
            baseline_mean = np.mean(baseline_rates)
            threshold = baseline_mean * 10   # adaptive threshold

            # -------- DECISION --------
            if flow_rate > threshold:
                status = "ATTACK (Traffic Spike)"
                severity = "HIGH"

            elif -1 in preds:
                status = "AI ANOMALY"
                severity = "MEDIUM"

            else:
                status = "NORMAL"
                severity = "LOW"

        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        print(f"{status} | rate={int(flow_rate)}")

        c.execute(
            "INSERT INTO logs (time,status,severity) VALUES (?,?,?)",
            (now, status, severity)
        )
        conn.commit()

        time.sleep(5)

    except Exception as e:
        print("Error:", e)