# Adversarial Attacks Against ML-Based IDS

FastAPI backend: train intrusion detectors on NSL-KDD, evade them with FGSM/PGD, then harden with adversarial training.

## Quick Start for Teammates (Use Pretrained Models — Do Not Retrain)

The pretrained models are already saved in `./models`. To keep results identical across the team for testing and the final report, **do not run `train.py` or `POST /defend`**—just build and start the container:

```bash
docker compose up -d --build
```

The server automatically loads the pretrained models from `./models` on startup.

- Dashboard: `http://127.0.0.1:8000`
- API docs: `http://127.0.0.1:8000/docs`
- Verify API (optional): `docker compose exec ids-api python test_api.py` (note: `test_api.py` calls `POST /defend`; skip it if you only want to query the shared models).

## Retraining Models (Maintainers Only)

Only run this if you intentionally want to regenerate the shared `./models` artifacts:

```bash
docker compose run --rm ids-api python train.py --force
docker compose up -d
```

## Local Run (without Docker)

```bash
pip install -r requirements.txt
uvicorn app.main:app            # loads saved models from ./models on startup
```

## Endpoints

| Method | Path | Body / Payload | Description |
|---|---|---|---|
| GET | `/health`, `/metrics` | — | Health check and clean test-set metrics |
| POST | `/attack` | `{"method": "fgsm" or "pgd", "eps": 0.1}` | Run evasion attack against all loaded models |
| POST | `/defend` | `{"eps": 0.1}` | Adversarial training for `mlp_defended` (saved to `models/`) |
| POST | `/predict` | `{"index": 0, "model": "mlp"}` | Single-flow prediction on `KDDTest+` |
| POST | `/capture` | `{"seconds": 10, "interface": null}` | Live packet capture on container/host interfaces |
| POST | `/capture/test` | — | Generate and classify synthetic normal + attack Scapy packets |
| POST | `/capture/pcap` | Raw `.pcap` / `.pcapng` bytes | Parse and classify an uploaded packet capture file |

## Design

- `app/data.py`: log scaling, one-hot encoding, min-max fitted on train only.
- `app/attacks.py`: white-box FGSM/PGD on the MLP; only 7 traffic-shape features change.
- `app/engine.py`: models (`mlp`, `random_forest`, `logistic`, `mlp_defended`), transfer attacks, adversarial training, and atomic `.joblib` persistence in `models/` (with `models/metadata.json`).
- `app/network.py`: Scapy packet-to-flow feature extraction, live capture, PCAP parsing, synthetic test traffic, and cached `network_rf.joblib` model.
- `train.py`: one-shot training CLI for reproducible, shared model weights across teammates.

## Results (`eps = 0.1`, 12,833 malicious test flows)

| Model | Detection before | After FGSM | After PGD |
|---|---|---|---|
| MLP | 69.2% | 57.6% | 57.3% |
| Random forest (transfer) | 61.2% | 49.3% | 49.0% |
| Logistic regression (transfer) | 62.3% | 60.3% | 60.4% |
| Defended MLP (direct attack) | 70.3% | 68.0% | 67.7% |

## Live Network Monitor

- **In Docker**: `POST /capture` sniffs all active container interfaces (`eth0`, `lo`, etc.) with `NET_RAW`/`NET_ADMIN` capabilities. Because Docker Desktop on Windows/macOS runs inside a Linux VM, container sniffing does not see the host's Wi-Fi/Ethernet NIC directly.
  - Use **Test traffic (`POST /capture/test`)** in the dashboard to exercise the full packet-parsing and Random Forest pipeline on synthetic normal + attack flows.
  - Use **Analyze .pcap (`POST /capture/pcap`)** to upload a `.pcap`/`.pcapng` file captured on your host (e.g. with Wireshark).
- **On a host OS directly**: run as administrator/root (Windows also needs Npcap), or run offline via `python -m app.network capture.pcap`.
- Only capture on networks you are authorised to monitor. The live monitor uses a separate Random Forest trained on the 15 NSL-KDD features derivable from packet headers; NSL-KDD traffic is old, so expect false alarms and misses. FGSM/PGD attacks do not apply to this live model.

## Limitations

- Attacks are in feature space: a perturbed vector may not correspond to real, working traffic.
- Saved models are `scikit-learn` `.joblib` artifacts—keep `scikit-learn` versions aligned across teammates (`requirements.txt`).
- The defense is evaluated only against PGD/FGSM at the chosen `eps`.
- State is in memory and there is no authentication; keep it on localhost.

## Dashboard

`app/static/index.html`, served at `/`. It loads Tailwind, D3 and fonts from CDNs, so it needs internet.
If the API is unreachable it can show simulated data, labelled `PREVIEW`. Present only `LIVE` API results.
