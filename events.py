"""Validated flow input, per-detector evidence and durable local history."""
from datetime import datetime, timezone
import hashlib
from ipaddress import IPv4Address, IPv6Address
import json
import sqlite3
from contextlib import contextmanager

import pandas as pd
from pydantic import BaseModel, ConfigDict, Field, AwareDatetime, field_validator

from detector import NAMES
from dataset import FEATURES, ENTITIES, NUMERIC

IP = IPv4Address | IPv6Address


def now():
    return datetime.now(timezone.utc)


class Flow(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, str_strip_whitespace=True)
    event_id: str | None = Field(None, min_length=1, max_length=120, pattern=r"^[a-zA-Z0-9_.:-]+$")
    timestamp: AwareDatetime = Field(default_factory=now)
    srcip: IP
    dstip: IP
    sport: int | None = Field(None, ge=0, le=65535)
    dsport: int | None = Field(None, ge=0, le=65535)
    proto: str = Field(min_length=1, max_length=32)
    service: str = Field("-", min_length=1, max_length=64)
    state: str = Field("-", min_length=1, max_length=32)
    dur: float = Field(ge=0, le=1e10)
    sbytes: int = Field(ge=0, le=2**63-1)
    dbytes: int = Field(ge=0, le=2**63-1)
    spkts: int = Field(ge=0, le=2**63-1)
    dpkts: int = Field(ge=0, le=2**63-1)
    sttl: int | None = Field(None, ge=0, le=255)
    dttl: int | None = Field(None, ge=0, le=255)
    sloss: int | None = Field(None, ge=0, le=2**31-1)
    dloss: int | None = Field(None, ge=0, le=2**31-1)
    user: str | None = Field(None, max_length=120)
    host: str | None = Field(None, max_length=120)
    process: str | None = Field(None, max_length=160)
    origin: str = Field("flow", max_length=64)

    @field_validator("proto", "state", "service")
    @classmethod
    def normalize(cls, val):
        return val.lower()

    def record(self):
        row = self.model_dump(mode="json")
        row["timestamp"] = self.timestamp.astimezone(timezone.utc).isoformat()
        row["event_id"] = self.event_id or hashlib.sha256(
            json.dumps(row, sort_keys=True).encode()).hexdigest()
        return row


def score(model, events):
    rows = [e.record() for e in events]
    frame = pd.DataFrame(rows, columns=FEATURES + ENTITIES)
    # Mirror training precision so identical values take identical tree paths.
    for k in NUMERIC:
        frame[k] = pd.to_numeric(frame[k], errors="coerce").astype("float32")
    scores, classes, raw = model.predict(frame)
    for row, views, prediction, values in zip(rows, scores, classes, raw):
        fired = [name for name, v, threshold in zip(NAMES[:3], views, model.thresholds)
                 if v >= threshold]
        risk = float(views[-1])
        alert = bool(risk >= model.thresholds[-1])
        seen = model.graph.support(row["srcip"], row["dstip"], row["proto"], row["service"])
        evidence = {k: {"raw": float(v), "score": float(s), "weight": float(w),
                        "contribution": float(s*w), "threshold": float(t), "fired": k in fired}
                    for k, v, s, w, t in zip(NAMES, values, views, model.weights, model.thresholds)}
        decision = "Alert" if alert else "Below threshold"
        primary = max(evidence, key=lambda k: evidence[k]["contribution"])
        reason = (f"{decision}. Risk {risk:.3f} against {model.thresholds[-1]:.3f}. "
                  f"XGBoost predicted {prediction}. Largest contribution from {primary} "
                  f"({evidence[primary]['contribution']:.3f}). "
                  f"Independent thresholds met by {', '.join(fired) or 'no individual detector'}. "
                  f"Reference graph contains {seen} flows for this source, destination and service.")
        row.update({"@timestamp": now().isoformat(), "risk": risk, "alert": alert,
                    "threshold": model.thresholds[-1], "classification": str(prediction),
                    "fired": fired, "reference_count": seen, "evidence": evidence,
                    "reason": reason, "imputed": [k for k in FEATURES if row[k] is None]})
    return rows


class Store:
    """Append once per event ID. Pending documents remain available across restarts."""
    def __init__(self, path):
        self.path = str(path)
        with self.db() as con:
            con.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS events (
              seq INTEGER PRIMARY KEY, id TEXT UNIQUE NOT NULL, risk REAL NOT NULL,
              alert INTEGER NOT NULL, body TEXT NOT NULL, indexed INTEGER NOT NULL DEFAULT 0);
            CREATE INDEX IF NOT EXISTS outbox ON events(indexed, seq);
            CREATE INDEX IF NOT EXISTS risks ON events(alert, risk DESC);
            """)

    @contextmanager
    def db(self):
        db = sqlite3.connect(self.path, timeout=10)
        try:
            with db:
                yield db
        finally:
            db.close()

    def add(self, docs):
        with self.db() as db:
            db.executemany("INSERT OR IGNORE INTO events(id,risk,alert,body) VALUES (?,?,?,?)",
                           [(r["event_id"], r["risk"], int(r["alert"]),
                             json.dumps(r, allow_nan=False)) for r in docs])
            return db.total_changes

    def recent(self, n, alerts=False, ranked=False, pending=False, query=""):
        cond, args = ["1=1"], []
        if alerts:
            cond.append("alert=1")
        if pending:
            cond.append("indexed=0")
        if query:
            cond.append("instr(lower(body),lower(?))>0")
            args.append(query)
        order = "seq ASC" if pending else ("risk DESC,seq DESC" if ranked else "seq DESC")
        sql = "SELECT body FROM events WHERE " + " AND ".join(cond) + " ORDER BY " + order + " LIMIT ?"
        with self.db() as db:
            return [json.loads(r[0]) for r in db.execute(sql, args+[n])]

    def confirm(self, ids):
        with self.db() as db:
            db.executemany("UPDATE events SET indexed=1 WHERE id=?", [(k,) for k in ids])

    def summary(self):
        with self.db() as db:
            n, a, idx, peak = db.execute(
                "SELECT COUNT(*),SUM(alert),SUM(indexed),MAX(risk) FROM events").fetchone()
            bins = [0] * 10
            for key, value in db.execute(
                    "SELECT min(9,cast(risk*10 AS integer)),count(*) FROM events GROUP BY 1"):
                bins[key] = value
        return dict(total=n, alerts=a or 0, indexed=idx or 0, peak=peak or 0, histogram=bins)
