# Packaged model evaluation

[Training and validation run](https://github.com/else715/ai-siem-analyst/actions/runs/52329264613) · [Source revision](https://github.com/else715/ai-siem-analyst/tree/8eec05e1ecf8b5d7db369ec7553939f32f763f37) · [Full measurements](package-metrics.json)

The [project ZIP](https://github.com/else715/ai-siem-analyst/actions/runs/52329264613/artifacts/18064926262) includes the model and its corresponding output. GitHub requires sign-in to download workflow artifacts. Scheduled expiration is 28 March 2027. After that, use the branch source to train a new model.

| Integrity check | SHA-256 |
|---|---|
| Project ZIP | `e0f3b3908f66c8bd751d1d35436e61d2e0e02a322e5d928700a8368fbe935ef2` |
| Model file | `b439cefdc01cf80663de52ddfdb964092692133de281fcd1a98fe2bb1e1253b6` |

The ensemble caught 25,735 of 28,166 attack flows, including 2,969 of 3,448 withheld attacks. It raised 1,725 false alarms on 384,845 benign flows. Relative to the same run's XGBoost baseline, that saved 152 false alarms at the cost of 174 additional missed attacks. Although held-out F1 improved, held-out recall fell by 1.80 percentage points.

The validation search assigned weights of 0.70, 0.10 and 0.20 to XGBoost, Isolation Forest and GraphSAGE respectively. The alert threshold was 0.565292. This is a normalized risk index, not a calibrated posterior probability.

## Test metrics


Kaggle mrwellsdavid/unsw-nb15/versions/1. Held out Backdoors and Shellcode.

The known and unseen panels each use the same benign test flows. The combined panel counts each flow once.

| Test set | Model | Precision | Recall | F1 | FPR | AP | FP | FN |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| all | xgboost | 0.9324 | 0.9199 | 0.9261 | 0.00488 | 0.9843 | 1877 | 2257 |
| all | isolation_forest | 0.7383 | 0.3271 | 0.4533 | 0.00848 | 0.5722 | 3265 | 18954 |
| all | graphsage | 0.8589 | 0.8148 | 0.8363 | 0.00980 | 0.9389 | 3770 | 5216 |
| all | ensemble | 0.9372 | 0.9137 | 0.9253 | 0.00448 | 0.9852 | 1725 | 2431 |
| known | xgboost | 0.9242 | 0.9256 | 0.9249 | 0.00488 | 0.9839 | 1877 | 1840 |
| known | isolation_forest | 0.7139 | 0.3297 | 0.4511 | 0.00848 | 0.5449 | 3265 | 16569 |
| known | graphsage | 0.8421 | 0.8133 | 0.8275 | 0.00980 | 0.9313 | 3770 | 4614 |
| known | ensemble | 0.9296 | 0.9210 | 0.9253 | 0.00448 | 0.9849 | 1725 | 1952 |
| unseen | xgboost | 0.6176 | 0.8791 | 0.7255 | 0.00488 | 0.8365 | 1877 | 417 |
| unseen | isolation_forest | 0.2456 | 0.3083 | 0.2734 | 0.00848 | 0.1538 | 3265 | 2385 |
| unseen | graphsage | 0.4302 | 0.8254 | 0.5656 | 0.00980 | 0.7496 | 3770 | 602 |
| unseen | ensemble | 0.6325 | 0.8611 | 0.7293 | 0.00448 | 0.8545 | 1725 | 479 |

## Attack flows detected

| Family | Total | XGBoost | Isolation Forest | GraphSAGE | Ensemble |
|---|---:|---:|---:|---:|---:|
| Analysis | 1554 | 1477 | 954 | 1544 | 1478 |
| Backdoors | 1937 | 1888 | 1062 | 1797 | 1886 |
| DoS | 2393 | 2288 | 1144 | 2246 | 2286 |
| Exploits | 6730 | 6464 | 1244 | 5979 | 6436 |
| Fuzzers | 5542 | 4250 | 1270 | 3784 | 4168 |
| Generic | 4563 | 4502 | 2616 | 3264 | 4501 |
| Reconnaissance | 3911 | 3872 | 920 | 3262 | 3872 |
| Shellcode | 1511 | 1143 | 1 | 1049 | 1083 |
| Worms | 25 | 25 | 1 | 25 | 25 |

## Performance

Model fitting and selection took 47.2 seconds. Batch scoring processed 124,774 events/s. Single-event median latency was 6.68 ms and p95 was 6.99 ms. These exclude HTTP, storage and indexing.

The classification field can name only classes seen during fitting. Detection of a held-out flow means that it crossed the binary alert threshold. This split tests new families in a familiar lab network. It does not measure performance on a new organization or in a future time window.

## End-to-end verification

The [Linux training job](https://github.com/else715/ai-siem-analyst/actions/runs/52329264613/job/161843774985) saved and reloaded the model. Nine tests passed on Linux and again on the [Windows runner](https://github.com/else715/ai-siem-analyst/actions/runs/52329264613/job/161845123288). The Windows check installed the extracted package through Start.cmd, started the local API and scored three synthetic examples.

The [Elastic integration job](https://github.com/else715/ai-siem-analyst/actions/runs/52329264613/job/161845123242) verified Logstash input, SQLite acknowledgements, Elasticsearch indexing and all three chart queries. Chrome rendered the monitor, evaluation view, three Kibana charts and a saved search showing the scored flows. The replay inserted 1,000 sampled test flows and raised 58 alerts. That count measures replay behavior, not accuracy. The full labeled evaluation above is the basis for performance claims.

[Download the four UI screenshots](https://github.com/else715/ai-siem-analyst/actions/runs/52329264613/artifacts/18064616858). They show synthetic examples and the evaluation dashboard. No private logs or dissertation slides were included.
