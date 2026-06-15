from scapy.all import sniff, IP, TCP, conf
import pandas as pd
import time

flows = {}

INTERFACE = conf.iface  # auto-detect

def process(pkt):
    if IP in pkt and TCP in pkt:
        key = (pkt[IP].src, pkt[IP].dst)
        now = time.time()

        if key not in flows:
            flows[key] = {"start": now, "fwd": 0, "bytes": 0}

        flows[key]["fwd"] += 1
        flows[key]["bytes"] += len(pkt)

def export():
    rows = []
    now = time.time()

    for v in flows.values():
        duration = now - v["start"]
        fwd = v["fwd"]
        b = v["bytes"]

        rows.append([
            fwd,
            0,
            duration,
            b,
            b/max(duration,1),
            b/max(fwd,1),
            0
        ])

    df = pd.DataFrame(rows, columns=[
        'Total Fwd Packets','Total Backward Packets','Flow Duration',
        'Total Length of Fwd Packets','Flow Bytes/s',
        'Fwd Packet Length Mean','Bwd Packet Length Mean'
    ])

    df.to_csv("data/live.csv", index=False)
    print(f"Live updated ({len(df)} flows)")

print(f"Using interface: {INTERFACE}")
print("Capturing continuously...")

while True:
    # Capture a short window, export, then reset so each file reflects recent traffic.
    sniff(prn=process, timeout=3, store=False)
    export()
    flows.clear()