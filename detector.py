"""Fit independent views and choose operating points on validation events only."""
import time
import numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import MinMaxScaler, OneHotEncoder, LabelEncoder, FunctionTransformer
from xgboost import XGBClassifier

from graph import GraphDetector
from dataset import CATEGORICAL, NUMERIC

NAMES = ["xgboost", "isolation_forest", "graphsage", "ensemble"]


def operating_point(y, score, budget):
    """Maximize validation F1 at or below a false alarm budget. Respect ties."""
    order = np.argsort(-score, kind="stable")
    scores, y = score[order], np.asarray(y, int)[order]
    end = np.r_[np.flatnonzero(np.diff(scores)), len(y)-1]
    tp = y.cumsum()[end]
    fp = end + 1 - tp
    negatives = len(y) - y.sum()
    valid = fp <= budget * negatives
    if not valid.any():
        return 1.000001, 0.
    f1 = (2. * tp) / np.maximum(1, y.sum() + tp + fp)
    best = int(np.argmax(np.where(valid, f1, -1)))
    return float(scores[end[best]]), float(f1[best])


def weighted(scores, weights):
    # The same arithmetic is used for a single live event and batch validation.
    a, b, c = weights
    return scores[:, 0]*a + scores[:, 1]*b + scores[:, 2]*c


class Hybrid:
    def __init__(self, seed=42, budget=.01, fast=False):
        self.seed, self.budget, self.fast = seed, budget, fast
        self.seconds = {}

    def fit(self, d, partition):
        start = time.perf_counter()
        train = d.iloc[partition["fit"]]
        self.pre = ColumnTransformer([
            ("num", make_pipeline(SimpleImputer(strategy="median"),
                                   FunctionTransformer(np.log1p),
                                   MinMaxScaler(clip=True)), NUMERIC),
            ("cat", OneHotEncoder(handle_unknown="ignore", max_categories=16,
                                  sparse_output=False, dtype=np.float32), CATEGORICAL)],
            sparse_threshold=0.)
        X = self.pre.fit_transform(train).astype("float32")
        self.labels = LabelEncoder()
        y = self.labels.fit_transform(train.attack_cat)
        self.normal = int(self.labels.transform(["Normal"])[0])
        self.seconds["features"] = time.perf_counter() - start
        start = time.perf_counter()
        self.xgb = XGBClassifier(
            n_estimators=4 if self.fast else 85, max_depth=7, learning_rate=.14,
            min_child_weight=2, subsample=.85, colsample_bytree=.85,
            n_jobs=2, tree_method="hist", random_state=self.seed,
            eval_metric="mlogloss")
        self.xgb.fit(X, y)
        self.seconds["xgboost"] = time.perf_counter() - start
        start = time.perf_counter()
        # No labels are provided to the unsupervised model. Its threshold
        # is calibrated separately for fair comparison with the other views.
        self.iso = IsolationForest(n_estimators=8 if self.fast else 100,
                                   max_samples=min(512, len(X)), contamination="auto",
                                   n_jobs=2, random_state=self.seed).fit(X)
        self.seconds["isolation_forest"] = time.perf_counter() - start
        del X, train
        start = time.perf_counter()
        self.graph = GraphDetector().fit(d.iloc[partition["context"]], d.iloc[partition["edge"]],
                                         self.seed, 5 if self.fast else 100)
        self.seconds["graphsage"] = time.perf_counter() - start
        start = time.perf_counter()
        val = d.iloc[partition["val"]]
        raw, _ = self.raw(val)
        self.scale = MinMaxScaler(clip=True).fit(raw)
        scores = self.scale.transform(raw)
        yv = val.label.to_numpy()
        points = [operating_point(yv, v, self.budget) for v in scores.T]
        # Positive weights preserve all three views. Report when a standalone
        # detector is stronger than this constrained ensemble.
        candidates = []
        for a in range(1, 9):
            for b in range(1, 10-a):
                w = [a/10, b/10, (10-a-b)/10]
                thr, f1 = operating_point(yv, weighted(scores, w), self.budget)
                candidates.append((f1, -sum(t*t for t in w), thr, w))
        f1, _, thr, self.weights = max(candidates)
        points.append((thr, f1))
        self.thresholds, self.validation_f1 = map(list, zip(*points))
        self.seconds["validation"] = time.perf_counter() - start
        return self

    def raw(self, frame):
        x = self.pre.transform(frame).astype("float32")
        class_probs = self.xgb.predict_proba(x)
        attack = np.clip(1. - class_probs[:, self.normal], 0., 1.)
        prediction = self.labels.inverse_transform(class_probs.argmax(axis=1))
        anomaly = -self.iso.score_samples(x)
        graph = self.graph.predict(frame)
        return np.column_stack([attack, anomaly, graph]), prediction

    def predict(self, frame):
        raw, classes = self.raw(frame)
        scores = self.scale.transform(raw)
        combined = weighted(scores, self.weights)
        return np.column_stack([scores, combined]), classes, raw
