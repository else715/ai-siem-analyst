# Hybrid SIEM evaluation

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
| known | graphsage | 0.8421 | 0.8133 | 0.8275 | 0.00980 | 0.9312 | 3770 | 4614 |
| known | ensemble | 0.9296 | 0.9210 | 0.9253 | 0.00448 | 0.9849 | 1725 | 1952 |
| unseen | xgboost | 0.6176 | 0.8791 | 0.7255 | 0.00488 | 0.8365 | 1877 | 417 |
| unseen | isolation_forest | 0.2456 | 0.3083 | 0.2734 | 0.00848 | 0.1538 | 3265 | 2385 |
| unseen | graphsage | 0.4302 | 0.8254 | 0.5656 | 0.00980 | 0.7495 | 3770 | 602 |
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

Model fitting and selection took 46.6 seconds. Batch scoring processed 130,031 events/s. Single-event median latency was 6.30 ms and p95 was 6.48 ms. These exclude HTTP, storage and indexing.

The classification field can name only classes seen during fitting. Detection of a held-out flow means that it crossed the binary alert threshold. This split tests new families in a familiar lab network. It does not measure performance on a new organization or in a future time window.
