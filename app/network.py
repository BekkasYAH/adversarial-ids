"""Live network sensor: packets -> connections -> NSL-KDD features -> verdict.

Usage: python -m app.network capture.pcap
Live capture needs administrator/root rights (and Npcap on Windows).
"""
import os
import sys
from functools import lru_cache
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from scapy.all import ICMP, IP, TCP, UDP, rdpcap, sniff
from sklearn.ensemble import RandomForestClassifier

from .data import _read

MODELS_DIR = Path(os.environ.get("MODELS_DIR", Path(__file__).resolve().parent.parent / "models"))

# Only the features that can be derived from packet headers and sizes.
NUMERIC = ["duration", "src_bytes", "dst_bytes", "land", "wrong_fragment", "urgent", "count",
           "srv_count", "serror_rate", "rerror_rate", "same_srv_rate", "diff_srv_rate"]
CATEGORICAL = ["protocol_type", "service", "flag"]
SERVICES = {20: "ftp_data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
            80: "http", 110: "pop_3", 143: "imap4", 443: "http_443"}


@lru_cache(maxsize=1)
def model(force: bool = False):
    path = MODELS_DIR / "network_rf.joblib"
    if not force and path.exists():
        return joblib.load(path)
    frame = _read("KDDTrain+.txt")
    x = pd.get_dummies(frame[NUMERIC + CATEGORICAL], columns=CATEGORICAL, dtype=float)
    forest = RandomForestClassifier(100, n_jobs=-1, random_state=42)
    fitted = (forest.fit(x, frame.label != "normal"), x.columns)
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(fitted, path)
    return fitted


def connections(packets):
    flows = {}
    for p in packets:
        if IP not in p:
            continue
        ip = p[IP]
        layer = p[TCP] if TCP in p else p[UDP] if UDP in p else None
        proto = "tcp" if TCP in p else "udp" if UDP in p else "icmp" if ICMP in p else None
        if proto is None:
            continue
        sport, dport = (layer.sport, layer.dport) if layer else (0, 0)
        key = (proto, ip.src, sport, ip.dst, dport)
        reverse = (proto, ip.dst, dport, ip.src, sport)
        forward = reverse not in flows
        f = flows.setdefault(key if forward else reverse, {
            "start": float(p.time), "end": float(p.time), "src": ip.src, "dst": ip.dst,
            "sport": sport, "dport": dport, "protocol_type": proto, "src_bytes": 0,
            "dst_bytes": 0, "wrong_fragment": 0, "urgent": 0, "seen": set()})
        f["end"] = float(p.time)
        body = layer.payload if layer else p[ICMP].payload
        f["src_bytes" if forward else "dst_bytes"] += len(body)
        f["wrong_fragment"] += int(ip.frag > 0)
        if proto == "tcp":
            flags, side = str(layer.flags), "c" if forward else "s"
            f["seen"].update(side + x for x in flags)
            f["urgent"] += int("U" in flags)
    return sorted(flows.values(), key=lambda f: f["start"])


def tcp_state(f):
    """Approximate the KDD connection status flag."""
    seen = f["seen"]
    if f["protocol_type"] != "tcp":
        return "SF"
    if "sS" not in seen:
        return "REJ" if "sR" in seen else "RSTO" if "cR" in seen else "S0" if "cS" in seen else "OTH"
    if "cR" in seen:
        return "RSTO"
    if "sR" in seen:
        return "RSTR"
    return "SF" if {"cF", "sF"} <= seen else "S1"


def features(flows):
    for i, f in enumerate(flows):
        f["flag"] = tcp_state(f)
        f["service"] = ("eco_i" if f["protocol_type"] == "icmp" else
                        "domain_u" if (f["protocol_type"], f["dport"]) == ("udp", 53) else
                        SERVICES.get(f["dport"], "private"))
        f["duration"] = int(f["end"] - f["start"])
        f["land"] = int((f["src"], f["sport"]) == (f["dst"], f["dport"]))
        # KDD window statistics: connections in the previous two seconds.
        recent = [g for g in flows[: i + 1] if f["start"] - g["start"] <= 2]
        host = [g for g in recent if g["dst"] == f["dst"]]
        f["count"] = len(host)
        f["srv_count"] = sum(g["dport"] == f["dport"] for g in recent)
        f["serror_rate"] = np.mean([g["flag"] in ("S0", "S1") for g in host])
        f["rerror_rate"] = np.mean([g["flag"] == "REJ" for g in host])
        f["same_srv_rate"] = np.mean([g["dport"] == f["dport"] for g in host])
        f["diff_srv_rate"] = 1 - f["same_srv_rate"]
    return flows


def classify(packets):
    flows = features(connections(packets))
    if not flows:
        return {"packets": len(packets), "connections": 0, "alerts": 0, "results": []}
    forest, columns = model()
    x = pd.get_dummies(pd.DataFrame(flows)[NUMERIC + CATEGORICAL], columns=CATEGORICAL, dtype=float)
    scores = forest.predict_proba(x.reindex(columns=columns, fill_value=0.0))[:, 1]
    results = [{"source": f"{f['src']}:{f['sport']}", "target": f"{f['dst']}:{f['dport']}",
                "protocol": f["protocol_type"], "state": f["flag"],
                "score": round(float(s), 3), "alert": bool(s >= 0.5)}
               for f, s in zip(flows, scores)]
    alerts = sum(r["alert"] for r in results)
    results.sort(key=lambda r: -r["score"])
    return {"packets": len(packets), "connections": len(results), "alerts": alerts,
            "results": results[:50]}


def capture(seconds, interface=None):
    return classify(sniff(timeout=seconds, iface=interface, count=5000))


if __name__ == "__main__":
    print(classify(rdpcap(sys.argv[1])))
