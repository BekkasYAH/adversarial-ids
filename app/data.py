"""NSL-KDD download, loading and preprocessing."""
from pathlib import Path
from urllib.request import urlretrieve

import numpy as np
import pandas as pd

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
URL = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/{}"

COLUMNS = """duration protocol_type service flag src_bytes dst_bytes land wrong_fragment urgent hot
num_failed_logins logged_in num_compromised root_shell su_attempted num_root num_file_creations
num_shells num_access_files num_outbound_cmds is_host_login is_guest_login count srv_count
serror_rate srv_serror_rate rerror_rate srv_rerror_rate same_srv_rate diff_srv_rate
srv_diff_host_rate dst_host_count dst_host_srv_count dst_host_same_srv_rate
dst_host_diff_srv_rate dst_host_same_src_port_rate dst_host_srv_diff_host_rate
dst_host_serror_rate dst_host_srv_serror_rate dst_host_rerror_rate
dst_host_srv_rerror_rate label difficulty""".split()

CATEGORICAL = ["protocol_type", "service", "flag"]
# Traffic-shape features an attacker can plausibly influence (padding, timing, rate).
MUTABLE = ["duration", "src_bytes", "dst_bytes", "count", "srv_count",
           "dst_host_count", "dst_host_srv_count"]


def _read(name: str) -> pd.DataFrame:
    path = DATA_DIR / name
    if not path.exists():
        DATA_DIR.mkdir(exist_ok=True)
        urlretrieve(URL.format(name), path)
    return pd.read_csv(path, names=COLUMNS)


def load():
    """Return X_train, y_train, X_test, y_test, mutable_mask, feature_names."""
    frames = [_read("KDDTrain+.txt"), _read("KDDTest+.txt")]
    y_train, y_test = [(f.label != "normal").to_numpy(int) for f in frames]
    xs = [f.drop(columns=["label", "difficulty"]) for f in frames]
    for x in xs:
        for col in ["duration", "src_bytes", "dst_bytes"]:
            x[col] = np.log1p(x[col])
    train, test = [pd.get_dummies(x, columns=CATEGORICAL, dtype=float) for x in xs]
    test = test.reindex(columns=train.columns, fill_value=0.0)
    low, high = train.min(), train.max()
    span = (high - low).replace(0, 1)
    scale = lambda x: ((x - low) / span).clip(0, 1).to_numpy(float)
    mask = train.columns.isin(MUTABLE).astype(float)
    return scale(train), y_train, scale(test), y_test, mask, list(train.columns)
