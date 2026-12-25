# Adversarial Attacks Against ML-Based IDS

FastAPI backend: train intrusion detectors on NSL-KDD, evade them with FGSM/PGD, then harden with adversarial training.

## Run
    pip install -r requirements.txt
    uvicorn app.main:app        # trains on startup; dashboard at http://127.0.0.1:8000, API docs at http://127.0.0.1:8000/docs
    python test_api.py          # end-to-end demo

## Endpoints
| Method | Path | Body |
|---|---|---|
| GET | /health, /metrics | |
| POST | /attack | {"method": "fgsm" or "pgd", "eps": 0.1} |
| POST | /defend | {"eps": 0.1} |
| POST | /predict | {"index": 0, "model": "mlp"} |

## Design
- `app/data.py`: log scaling, one-hot encoding, min-max fitted on train only.
- `app/attacks.py`: white-box FGSM/PGD on the MLP; only 7 traffic-shape features change.
- `app/engine.py`: models (MLP, random forest, logistic regression), transfer attacks, defense.

## Results (PGD, eps = 0.1)
| Model | Detection before | After attack |
|---|---|---|
| MLP | 69.2% | 57.3% |
| Random forest (transfer) | 61.2% | 49.0% |
| Logistic regression (transfer) | 62.3% | 60.4% |
| Defended MLP (direct attack) | 70.3% | 67.7% |

## Limitations
- Attacks are in feature space: a perturbed vector may not correspond to real, working traffic.
- Models are scikit-learn implementations trained locally, not pretrained weights.
- The defense is evaluated only against PGD/FGSM at the chosen eps.
- State is in memory and there is no authentication; keep it on localhost.

## Live network monitor
Start the server as administrator/root (Windows also needs Npcap), then use the dashboard button or
`POST /capture {"seconds": 10, "interface": null}`. Offline: `python -m app.network capture.pcap`.
Only capture on networks you are authorised to monitor. It uses a separate random forest trained on
the 15 NSL-KDD features derivable from packets. These are approximations and NSL-KDD traffic is old,
so expect false alarms and misses. The FGSM/PGD attacks do not apply to this live model.

## Dashboard
`app/static/index.html`, served at `/`. It loads Tailwind, D3 and fonts from CDNs, so it needs internet.
If the API is unreachable it can show simulated data, labelled PREVIEW. Present only LIVE API results.
