"""Training, evaluation, attack and defense logic."""
import threading

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.neural_network import MLPClassifier

from .attacks import ATTACKS
from .data import load


def _mlp():
    return MLPClassifier((64, 32), batch_size=512, max_iter=20, random_state=42)


class Engine:
    def __init__(self):
        self.models = {}
        self.lock = threading.Lock()

    def train(self):
        with self.lock:
            (self.x, self.y, self.xt, self.yt,
             self.mask, self.features) = load()
            models = {
                "mlp": _mlp(),
                "random_forest": RandomForestClassifier(100, n_jobs=-1, random_state=42),
                "logistic": LogisticRegression(max_iter=1000),
            }
            self.models = {n: m.fit(self.x, self.y) for n, m in models.items()}
        return self.metrics()

    def metrics(self):
        result = {}
        for name, model in self.models.items():
            pred = model.predict(self.xt)
            result[name] = {
                "accuracy": accuracy_score(self.yt, pred),
                "precision": precision_score(self.yt, pred),
                "recall": recall_score(self.yt, pred),
                "f1": f1_score(self.yt, pred),
            }
        return result

    def attack(self, method: str, eps: float):
        """Perturb malicious test flows; report the share detected by each model.

        Examples are crafted on the undefended MLP. For every other model this
        is a transfer (black-box) attack.
        """
        x = self.xt[self.yt == 1]
        y = np.ones(len(x))
        adv = ATTACKS[method](self.models["mlp"], x, y, self.mask, eps)
        report = {}
        for name, model in self.models.items():
            # The defended model is attacked directly (adaptive, white box).
            target = (ATTACKS[method](model, x, y, self.mask, eps)
                      if name == "mlp_defended" else adv)
            before = model.predict(x)
            after = model.predict(target)
            caught = before == 1
            report[name] = {
                "detection_before": float(before.mean()),
                "detection_after": float(after.mean()),
                "evasion_rate": float((after[caught] == 0).mean()) if caught.any() else 0.0,
            }
        return {"method": method, "eps": eps, "malicious_samples": len(x), "models": report}

    def defend(self, eps: float):
        """Adversarial training: retrain the MLP on clean plus perturbed flows."""
        with self.lock:
            model = _mlp()
            rng = np.random.default_rng(42)
            for _ in range(20):
                order = rng.permutation(len(self.x))
                for batch in np.array_split(order, len(order) // 512):
                    x, y = self.x[batch], self.y[batch]
                    if hasattr(model, "coefs_"):
                        # Craft attacks against the model as it is right now.
                        bad = x[y == 1]
                        ones = np.ones(len(bad))
                        adv = ATTACKS["pgd"](model, bad, ones, self.mask, eps, steps=5)
                        x = np.vstack([x, adv])
                        y = np.concatenate([y, ones.astype(int)])
                    model.partial_fit(x, y, classes=[0, 1])
            self.models["mlp_defended"] = model
        return self.metrics()["mlp_defended"]

    def predict(self, index: int, model: str):
        p = float(self.models[model].predict_proba(self.xt[index:index + 1])[0, 1])
        return {"model": model, "index": index, "attack_probability": p,
                "verdict": "attack" if p >= 0.5 else "normal",
                "truth": "attack" if self.yt[index] else "normal"}
