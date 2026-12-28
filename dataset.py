"""Find the original UNSW-NB15 four-part export, keeping Kaggle's cache intact."""
from pathlib import Path
import hashlib
import re

EXPECTED = [
    "7d851bbeabd27894ce39c8e78835c73341fc946652fb7743b9eff193b55eb511",
    "6130ad02873cc6069ae695cf2844f2e8c2e9a9a1b7532dd82ab8f202757cacf8",
    "ae990a96c3dfcd425ce2801aadb1727a34d5e0ae6d8215dbcdae60dedfaef640",
    "cdf563692d51d405541dd659ddcdad9fa01f001f05fe9fc4b67f00ca12fbc96a",
]

HANDLE = "mrwellsdavid/unsw-nb15"


def locate(root=None):
    if root is None:
        import kagglehub
        root = kagglehub.dataset_download(HANDLE + "/versions/1")
    files = {}
    for path in Path(root).rglob("*"):
        m = re.fullmatch(r"unsw[-_]?nb15[-_]([1-4])\.csv", path.name, re.I)
        if m and path.is_file():
            part = int(m[1])
            if part in files:
                raise ValueError(f"Duplicate part {part} under data directory")
            files[part] = path
    if set(files) != {1, 2, 3, 4}:
        raise ValueError(f"Expected four raw CSVs from {HANDLE}, found parts {sorted(files)}")
    return [files[i] for i in range(1, 5)]


def fingerprint(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


if __name__ == "__main__":
    import csv
    for path in locate():
        with path.open(encoding="latin1", newline="") as source:
            row = next(csv.reader(source))
        print(path.name, path.stat().st_size, len(row), fingerprint(path))
        assert len(row) == 49, "Expected raw flow schema"


# Positions in the original headerless 49-column CSVs. No precomputed window
# counts, attack metadata or absolute clock values enter the event classifiers.
COLUMNS = {0: "srcip", 1: "sport", 2: "dstip", 3: "dsport", 4: "proto",
           5: "state", 6: "dur", 7: "sbytes", 8: "dbytes", 9: "sttl",
           10: "dttl", 11: "sloss", 12: "dloss", 13: "service",
           16: "spkts", 17: "dpkts", 28: "stime", 29: "ltime",
           47: "attack_cat", 48: "label"}
NUMERIC = "dur sbytes dbytes sttl dttl sloss dloss spkts dpkts".split()
CATEGORICAL = ["proto", "state", "service"]
ENTITIES = ["srcip", "dstip"]
FEATURES = NUMERIC + CATEGORICAL
HELD = ("Backdoors", "Shellcode")
FAMILIES = ("Normal", "Fuzzers", "Analysis", "Backdoors", "DoS",
            "Exploits", "Generic", "Reconnaissance", "Shellcode", "Worms")


def read_data(root=None):
    import pandas as pd
    import numpy as np

    parts, sources = [], {}
    for i, path in enumerate(locate(root)):
        digest = fingerprint(path)
        if digest != EXPECTED[i]:
            raise ValueError(f"{path.name} differs from the pinned Kaggle v1 raw export")
        sources[path.name] = digest
        d = pd.read_csv(path, header=None, usecols=list(COLUMNS),
                        dtype={1: str, 3: str}, keep_default_na=False,
                        encoding="latin1", low_memory=False).rename(columns=COLUMNS)
        print("Read", path.name, len(d))
        for c in NUMERIC + ["stime", "ltime"]:
            v = pd.to_numeric(d[c], errors="coerce")
            d[c] = v.where(np.isfinite(v) & (v >= 0)).astype(
                "float64" if c in ("stime", "ltime") else "float32")
        for c in CATEGORICAL + ENTITIES:
            d[c] = d[c].str.strip().str.lower().replace("", "-").astype("category")
        d["attack_cat"] = d.attack_cat.str.strip().replace(
            {"Backdoor": "Backdoors", "": "Normal"}).astype("category")
        d["label"] = pd.to_numeric(d.label, errors="raise").astype("int8")
        parts.append(d)
    d = pd.concat(parts, ignore_index=True)
    parts.clear()
    for c in CATEGORICAL + ENTITIES + ["attack_cat"]:
        d[c] = d[c].astype("category")
    unexpected = set(d.attack_cat.unique()) - set(FAMILIES)
    if unexpected:
        raise ValueError(f"Unexpected class names {unexpected}")
    counts = {"raw_rows": len(d), "files_sha256": sources}
    ok = (d.srcip.ne("-") & d.dstip.ne("-") & d.stime.notna() &
          d.ltime.notna() & d.label.eq(d.attack_cat.ne("Normal").astype(int)))
    counts["invalid_or_inconsistent"] = int((~ok).sum())
    d = d.loc[ok].drop_duplicates(ignore_index=True)
    counts["duplicates"] = counts["raw_rows"] - counts["invalid_or_inconsistent"] - len(d)
    counts["retained"] = len(d)
    counts["imputed_fields"] = int(d[NUMERIC].isna().sum().sum())
    return d, counts


def split(d, held=HELD):
    """Group repeated flow profiles before partitioning. No target in the hash."""
    import pandas as pd
    import numpy as np
    if not set(held) <= set(d.attack_cat.unique()) or "Normal" in held or not held:
        raise ValueError("Select at least one existing attack family for holdout")
    h = pd.util.hash_pandas_object(d[ENTITIES + FEATURES], index=False)
    unseen = d.attack_cat.isin(held)
    reserved = h.isin(h[unseen])
    bucket = (h % 100).to_numpy()
    test = reserved.to_numpy() | (bucket >= 80)
    val = ~test & (bucket >= 65)
    fit = ~(test | val)
    # A disjoint fraction of fit supplies graph context. The rest teaches
    # the edge classifier without constructing its own reference edges.
    result = dict(fit=np.flatnonzero(fit), context=np.flatnonzero(fit & (bucket < 20)),
                  edge=np.flatnonzero(fit & (bucket >= 20)),
                  val=np.flatnonzero(val), test=np.flatnonzero(test))
    for part in ("fit", "val", "test"):
        if set(d.label.iloc[result[part]]) != {0, 1}:
            raise ValueError(f"Partition {part} needs benign and attack examples")
    if unseen[~test].any() or h[fit].isin(h[test | val]).any() or h[val].isin(h[test]).any():
        raise AssertionError("Partition overlap")
    return result


def histogram(d):
    return {str(k): int(v) for k, v in d.attack_cat.value_counts().items() if v}
