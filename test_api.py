"""End-to-end check: python test_api.py"""
import json

from fastapi.testclient import TestClient

from app.main import app

with TestClient(app) as client:
    def call(method, path, **kw):
        r = client.request(method, path, **kw)
        assert r.status_code == 200, r.text
        print(method, path, kw.get("json", ""), "\n", json.dumps(r.json(), indent=1))

    call("GET", "/metrics")
    for method in ("fgsm", "pgd"):
        call("POST", "/attack", json={"method": method, "eps": 0.1})
    call("POST", "/defend", json={"eps": 0.1})
    call("POST", "/attack", json={"method": "pgd", "eps": 0.1})
    call("POST", "/predict", json={"index": 0})
