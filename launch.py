"""Create a private Python environment and launch the analyst console."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import urllib.request
import venv
import webbrowser

ROOT = Path(__file__).resolve().parent
BASE = "http://127.0.0.1:8000"
ENV = ROOT / ".venv"
PY = ENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def run(*args):
    subprocess.run(list(map(str, args)), cwd=ROOT, check=True)


def prepare():
    if sys.version_info[:2] != (3, 11) or sys.maxsize < 2**32:
        raise SystemExit("Use 64-bit Python 3.11 to run this project.")
    if not PY.exists():
        venv.EnvBuilder(with_pip=True).create(ENV)
    marker = ENV / "siem-requirements.txt"
    deps = ["requirements.txt", "requirements-cpu.txt"]
    stamp = hashlib.sha256(b"".join((ROOT / f).read_bytes() for f in deps)).hexdigest()
    if not marker.is_file() or marker.read_text() != stamp:
        for requirements in deps:
            run(PY, "-m", "pip", "install", "-r", requirements)
        marker.write_text(stamp)


def open_when_ready():
    for _ in range(90):
        try:
            with urllib.request.urlopen(BASE + "/health", timeout=1) as resp:
                if resp.status == 200:
                    webbrowser.open(BASE)
                    return
        except OSError:
            time.sleep(1)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--retrain", action="store_true", help="Replace local artifacts using Kaggle")
    parser.add_argument("--elastic", action="store_true", help="Start the two local Docker services")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--prepare-only", action="store_true", help="Install, train if needed, and test")
    args = parser.parse_args()
    os.chdir(ROOT)
    prepare()
    if args.retrain or not all((ROOT / "artifacts" / name).exists()
                               for name in ["model.joblib", "metrics.json"]):
        print("Training from Kaggle. The first run downloads the public raw data.", flush=True)
        run(PY, "train.py")
    if args.prepare_only:
        run(PY, "-m", "unittest", "-v")
        return
    if args.elastic:
        run("docker", "compose", "up", "-d", "--wait", "--wait-timeout", "420")
        run(PY, "kibana.py")
        os.environ["ES_URL"] = "http://127.0.0.1:9200"
    if not args.no_browser:
        threading.Thread(target=open_when_ready, daemon=True).start()
    print("Open", BASE, "and press Ctrl+C here to stop the API.", flush=True)
    try:
        run(PY, "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", "8000")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
