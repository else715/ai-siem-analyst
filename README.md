# AI-enabled SIEM with an LLM analyst

**Project case study** · Python, Docker, Elasticsearch, Kibana, machine learning, retrieval-augmented generation

An analyst reviewing an alert needs to know what happened, why it was flagged and what still needs checking. I built a Dockerized SIEM that brings those questions into a single incident summary.

## From event to decision

```mermaid
flowchart TD
    A[Security events] --> B[Detection models]
    B --> C[Risk score and SHAP explanations]
    C --> D[Alerts in Elasticsearch]
    D --> E[LLM analyst]
    F[MITRE ATT&CK and threat intelligence] --> E
    E --> G[Incident summary for review]
    G --> H{Human approval}
    H -->|Approved| I[Policy-controlled response]
    H -->|Deferred| J[Further investigation]
    I --> K[Audit log]
    J --> K
```

I combined Random Forest, a Transformer IDS, BiLSTM with attention and an autoencoder to cover known patterns, event sequences and anomalies. I used SHAP to explain which features influenced the score. A feature that raises a score is a clue for investigation. It cannot establish intent.

The analyst agent retrieves relevant threat intelligence and MITRE ATT&CK context, then drafts a summary for review alongside the underlying alerts in Elasticsearch and Kibana.

## Example analyst handoff

This fictional example illustrates the review process. It is separate from the original deployment.

| Field | Analyst view |
| --- | --- |
| Observed | 12 failed sign-ins for a demo account followed by one success in six minutes |
| Why flagged | The failure count and event sequence differ from the account’s baseline |
| Possible explanation | A stale saved password could explain the failures |
| Missing evidence | Whether the successful session came from a recognized device |
| Decision | Defer response while the analyst checks device history and confirms the sign-in |

## Review criteria

- Can the reviewer trace each observation to an event?
- Does the summary distinguish retrieved background material from local evidence?
- Can a reviewer reconstruct who approved a response and why?

This repository documents the design. It contains no production logs, model weights or deployment code.
