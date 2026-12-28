"""Two-layer mean GraphSAGE on a frozen reference graph of IPs and services."""
from collections import Counter
import numpy as np
import torch
from torch import nn


def triples(frame):
    src = frame.srcip.to_numpy(dtype=object)
    dst = frame.dstip.to_numpy(dtype=object)
    key = frame.proto.astype(object) + "/" + frame.service.astype(object)
    return zip(src, dst, key)


class SAGE(nn.Module):
    def __init__(self, width):
        super().__init__()
        self.layer1 = nn.Linear(width * 2, 32)
        self.layer2 = nn.Linear(64, 16)
        self.decoder = nn.Sequential(nn.Linear(16 * 3 + 4, 32), nn.ReLU(),
                                     nn.Linear(32, 1))

    def forward(self, x, adj, nodes, features):
        for layer in [self.layer1, self.layer2]:
            # Each row of adj contains equal weights for up to 32 neighbors.
            neighbors = torch.sparse.mm(adj, x)
            x = torch.relu(layer(torch.cat([x, neighbors], dim=1)))
        return self.decoder(torch.cat([x[nodes].flatten(1), features], dim=1)).flatten()


class GraphDetector:
    def build(self, context, seed):
        # Separate IP and service namespaces. Rows 0 and 1 represent new entities.
        hosts = sorted(set(context.srcip.unique()) | set(context.dstip.unique()))
        traffic = Counter(triples(context))
        services = sorted({t[2] for t in traffic})
        self.ip = {name: i + 2 for i, name in enumerate(hosts)}
        self.svc = {name: i + len(hosts) + 2 for i, name in enumerate(services)}
        n = 2 + len(hosts) + len(services)
        profiles = np.zeros((n, 6), dtype=np.float32)
        profiles[1, 0] = 1
        profiles[len(hosts)+2:, 0] = 1
        edges = [set() for _ in range(n)]
        self.links = Counter()
        for (a, b, s), count in traffic.items():
            i, j, k = self.ip[a], self.ip[b], self.svc[s]
            profiles[i, 1] += count
            profiles[j, 2] += count
            profiles[k, 3] += count
            for u, v in [(i, j), (i, k), (j, k)]:
                edges[u].add(v)
                edges[v].add(u)
                self.links[u, v] += count
            self.links[i, j, k] += count
        rng = np.random.default_rng(seed)
        rows, cols, weights = [], [], []
        for node, neighbors in enumerate(edges):
            profiles[node, 4] = len(neighbors)
            profiles[node, 5] = sum(v >= len(hosts)+2 for v in neighbors)
            selected = sorted(neighbors)
            if len(selected) > 32:
                selected = rng.choice(selected, 32, replace=False)
            for v in selected:
                rows.append(node)
                cols.append(v)
                weights.append(1. / len(selected))
        profiles[:, 1:] = np.log1p(profiles[:, 1:])
        profiles /= np.maximum(1., profiles.max(axis=0))
        self.x = torch.from_numpy(profiles)
        self.adj = torch.sparse_coo_tensor([rows, cols], weights, (n, n)).coalesce()
        self.scale = np.log1p(len(context))

    def encode(self, keys):
        nodes, attributes = [], []
        for a, b, s in keys:
            i, j, k = self.ip.get(a, 0), self.ip.get(b, 0), self.svc.get(s, 1)
            nodes.append([i, j, k])
            attributes.append([self.links[i, j], self.links[i, k],
                               self.links[j, k], self.links[i, j, k]])
        return (torch.tensor(nodes, dtype=torch.long),
                torch.log1p(torch.tensor(attributes, dtype=torch.float32)) / float(self.scale))

    def fit(self, context, edges, seed=42, epochs=100):
        torch.manual_seed(seed)
        self.build(context, seed)
        # Exact compression of repeated triples for weighted binary cross entropy.
        # For identical logits, summed BCE equals count * BCE(mean target).
        total = Counter(triples(edges))
        positive = Counter(triples(edges.loc[edges.label == 1]))
        nodes, attr = self.encode(total.keys())
        count = torch.tensor(list(total.values()), dtype=torch.float32)
        y = torch.tensor([positive[t] for t in total], dtype=torch.float32) / count
        ratio = (len(edges) - int(edges.label.sum())) / max(1, int(edges.label.sum()))
        self.net = SAGE(self.x.size(1))
        optimizer = torch.optim.AdamW(self.net.parameters(), lr=0.015)
        loss_fn = nn.BCEWithLogitsLoss(weight=count / count.mean(),
                                      pos_weight=torch.tensor(min(20., ratio)))
        for _ in range(epochs):
            optimizer.zero_grad()
            loss = loss_fn(self.net(self.x, self.adj, nodes, attr), y)
            loss.backward()
            optimizer.step()
        self.net.eval()
        self.summary = {"hosts": len(self.ip), "services": len(self.svc),
                        "sampled_directed_links": self.adj._nnz(), "epochs": epochs,
                        "unique_training_triples": len(total), "final_loss": loss.item()}
        return self

    @torch.no_grad()
    def predict(self, d):
        ids = {}
        idx = np.fromiter((ids.setdefault(t, len(ids)) for t in triples(d)),
                          dtype=np.int64, count=len(d))
        nodes, attr = self.encode(ids.keys())
        logits = self.net(self.x, self.adj, nodes, attr)
        return torch.sigmoid(logits).numpy()[idx]

    def support(self, src, dst, protocol, service):
        return self.links[self.ip.get(src, 0), self.ip.get(dst, 0),
                          self.svc.get(protocol + "/" + service, 1)]
