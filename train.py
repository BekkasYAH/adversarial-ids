"""Train and persist all IDS models once so results are reproducible across teammates.

Usage:
    python train.py                  # train missing models (base + defended + network RF)
    python train.py --force          # retrain and overwrite all models
    python train.py --eps 0.1        # adversarial training epsilon (default: 0.1)
"""
import argparse
import json

from app import network
from app.engine import Engine


def main():
    parser = argparse.ArgumentParser(description="Train and save all IDS models.")
    parser.add_argument("--force", action="store_true", help="Retrain even if saved models exist.")
    parser.add_argument("--eps", type=float, default=0.1, help="Epsilon for adversarial training.")
    parser.add_argument("--no-defend", action="store_true", help="Skip adversarial training of mlp_defended.")
    args = parser.parse_args()

    engine = Engine()
    print(f"Training/loading base models in {engine.models_dir} ...")
    metrics = engine.train(force=args.force)

    if not args.no_defend and (args.force or "mlp_defended" not in engine.models):
        print(f"Training defended MLP (PGD eps={args.eps}) ...")
        metrics["mlp_defended"] = engine.defend(args.eps)

    print("Training/loading network packet Random Forest ...")
    network.model(force=args.force)

    print("\nSaved models & evaluation metrics:")
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
