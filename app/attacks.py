"""Evasion attacks in feature space against the MLP (white box)."""
import numpy as np


def input_gradient(mlp, x, y):
    """d(cross-entropy)/dx for a fitted binary ReLU MLPClassifier."""
    activations = [x]
    for w, b in zip(mlp.coefs_[:-1], mlp.intercepts_[:-1]):
        activations.append(np.maximum(activations[-1] @ w + b, 0))
    logit = activations[-1] @ mlp.coefs_[-1] + mlp.intercepts_[-1]
    delta = 1 / (1 + np.exp(-np.clip(logit, -50, 50))) - y[:, None]
    for i in range(len(mlp.coefs_) - 1, 0, -1):
        delta = (delta @ mlp.coefs_[i].T) * (activations[i] > 0)
    return delta @ mlp.coefs_[0].T


def fgsm(mlp, x, y, mask, eps):
    return np.clip(x + eps * np.sign(input_gradient(mlp, x, y)) * mask, 0, 1)


def pgd(mlp, x, y, mask, eps, steps=20):
    adv = x.copy()
    for _ in range(steps):
        adv = adv + (2.5 * eps / steps) * np.sign(input_gradient(mlp, adv, y)) * mask
        adv = np.clip(np.clip(adv, x - eps, x + eps), 0, 1)
    return adv


ATTACKS = {"fgsm": fgsm, "pgd": pgd}
