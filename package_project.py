"""Stage the distributable from a narrow allowlist. Never include collected logs."""
from pathlib import Path
import shutil
import json
from dataset import fingerprint

DEST = Path("package")
FILES = """
README.md METHODOLOGY.md Start.cmd launch.py
requirements.txt requirements-cpu.txt dataset.py audit.py train.py
graph.py detector.py events.py app.py collect.py indexer.py kibana.py
integration.py test_siem.py ui_check.py compose.yaml elastic/collector.conf
web/index.html web/app.js web/style.css examples/flows.jsonl examples/context.jsonl
artifacts/metrics.json artifacts/model.joblib artifacts/RESULTS.md
experiments/RESULTS.md experiments/reference.json
""".split()


def stage():
    DEST.mkdir(exist_ok=False)
    for file in FILES:
        dest = DEST / file
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(file, dest)
    report = json.loads((DEST / "artifacts/metrics.json").read_text(encoding="utf8"))
    assert fingerprint(DEST / "artifacts/model.joblib") == report["model_sha256"]
    print(len(FILES), "files staged for the Windows and Linux package")


if __name__ == "__main__":
    stage()
