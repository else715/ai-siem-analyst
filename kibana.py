"""Install the local data view, investigation search and Vega-Lite dashboard."""
import json
import requests

from indexer import Elastic, INDEX

KBN = "http://127.0.0.1:5601"
ES = "http://127.0.0.1:9200"
VIEW, BOARD = "hybrid-flow-view", "hybrid-siem-overview"
HEADERS = {"kbn-xsrf": "hybrid-siem"}


def search_source(view=False):
    search = {"query": {"language": "kuery", "query": ""}, "filter": []}
    if view:
        search["indexRefName"] = "kibanaSavedObjectMeta.searchSourceJSON.index"
    return {"searchSourceJSON": json.dumps(search)}


def chart(group, x, title, color, models=False):
    url = {"%context%": True, "%timefield%": "@timestamp", "index": INDEX,
           "body": {"size": 0, "aggs": {"groups": group}}}
    spec = {"$schema": "https://vega.github.io/schema/vega-lite/v5.json",
            "data": {"url": url, "format": {"property": "aggregations.groups.buckets"}},
            "mark": {"type": "bar", "color": color},
            "encoding": {"x": {"field": x, "type": "ordinal", "title": title},
                         "y": {"field": "doc_count", "type": "quantitative", "title": "Flows"},
                         "tooltip": [{"field": x}, {"field": "doc_count", "title": "Flows"}]}}
    if models:
        spec["transform"] = [{"calculate": "datum.trees.value", "as": "XGBoost"},
                             {"calculate": "datum.forest.value", "as": "Isolation Forest"},
                             {"calculate": "datum.graph.value", "as": "GraphSAGE"},
                             {"fold": ["XGBoost", "Isolation Forest", "GraphSAGE"],
                              "as": ["Model", "Mean score"]}]
        spec["encoding"] = {"x": {"field": "Model", "type": "nominal", "axis": {"labelAngle": 0}},
                            "y": {"field": "Mean score", "type": "quantitative",
                                  "scale": {"domain": [0, 1]}},
                            "tooltip": [{"field": "Model"}, {"field": "Mean score"}]}
    return json.dumps(spec)


def objects():
    yield {"type": "index-pattern", "id": VIEW,
           "attributes": {"title": INDEX, "timeFieldName": "@timestamp", "fields": "[]"},
           "references": []}
    yield {"type": "search", "id": "hybrid-investigate",
           "attributes": {"title": "Hybrid SIEM | Event evidence",
                          "columns": ["risk", "alert", "srcip", "dstip", "service",
                                      "classification", "fired", "reason"],
                          "sort": [["risk", "desc"]], "kibanaSavedObjectMeta": search_source(True)},
           "references": [{"type": "index-pattern", "id": VIEW,
                           "name": "kibanaSavedObjectMeta.searchSourceJSON.index"}]}
    means = {"filters": {"filters": [{"match_all": {}}]},
             "aggs": {k: {"avg": {"field": f"evidence.{v}.score"}} for k, v in
                      zip(["trees", "forest", "graph"], ["xgboost", "isolation_forest", "graphsage"])}}
    panels, refs = [], []
    plots = [
        ("Alert decisions", chart({"terms": {"field": "alert"}}, "key_as_string",
                                  "Alert", "#b65b3a")),
        ("Risk distribution", chart({"histogram": {"field": "risk", "interval": .1}},
                                    "key", "Lower edge", "#34736c")),
        ("Average detector scores", chart(means, "", "", "#4264aa", True))]
    for i, (title, spec) in enumerate(plots):
        vis = {"title": title, "type": "vega", "params": {"spec": spec}, "aggs": []}
        yield {"type": "visualization", "id": f"hybrid-chart-{i}",
               "attributes": {"title": title, "visState": json.dumps(vis),
                              "uiStateJSON": "{}", "description": "",
                              "kibanaSavedObjectMeta": search_source()}, "references": []}
    for i in range(4):
        kind = "search" if i == 3 else "visualization"
        ref = "hybrid-investigate" if i == 3 else f"hybrid-chart-{i}"
        name = f"panel_{i}"
        refs.append({"name": name, "id": ref, "type": kind})
        panels.append({"type": kind, "panelIndex": str(i), "panelRefName": name,
                       "embeddableConfig": {}, "version": "8.19.10",
                       "gridData": {"x": 0 if i == 3 else 16*i, "y": 14 if i == 3 else 0,
                                    "w": 48 if i == 3 else 16, "h": 22 if i == 3 else 14, "i": str(i)}})
    yield {"type": "dashboard", "id": BOARD, "references": refs,
           "attributes": {"title": "Hybrid SIEM | Threat monitoring", "description": "Scored flows",
                          "timeRestore": False, "version": 1, "panelsJSON": json.dumps(panels),
                          "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
                          "kibanaSavedObjectMeta": search_source()}}


def install():
    Elastic(ES).ensure()
    docs = list(objects())
    data = "\n".join(json.dumps(o) for o in docs) + "\n"
    r = requests.post(KBN + "/api/saved_objects/_import?overwrite=true",
                      headers=HEADERS, files={"file": ("hybrid.ndjson", data, "application/ndjson")},
                      timeout=60)
    if not r.ok:
        raise RuntimeError(r.text[:2500])
    result = r.json()
    if not result["success"] or result["successCount"] != len(docs):
        raise RuntimeError(str(result)[:2400])
    print("Imported", len(docs), "objects")
    print(KBN + "/app/dashboards#/view/" + BOARD)


if __name__ == "__main__":
    install()
