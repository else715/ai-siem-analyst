"""Find the original UNSW-NB15 four-part export, keeping Kaggle's cache intact."""
from pathlib import Path
import hashlib
import re

HANDLE = "mrwellsdavid/unsw-nb15"


def locate(root=None):
    if root is None:
        import kagglehub
        root = kagglehub.dataset_download(HANDLE)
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
