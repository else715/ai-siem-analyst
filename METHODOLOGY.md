# Experimental protocol and limitations

## Question

Can a lightweight hybrid detector reduce analyst workload while preserving the ability to flag attacks from families excluded from model development? The primary comparison is with the individual detectors on identical test events. An alert is a binary detection. XGBoost's class is a separate closed-set prediction.

## Data and partitions

The input is version 1 of [mrwellsdavid/unsw-nb15](https://www.kaggle.com/datasets/mrwellsdavid/unsw-nb15) on Kaggle. The original UNSW-NB15 creators are Nour Moustafa and Jill Slay. Cite their [2015 MilCIS paper](https://doi.org/10.1109/MilCIS.2015.7348942) and the [UNSW project](https://research.unsw.edu.au/projects/unsw-nb15-dataset) when using the dataset. Check the provider's terms before redistribution. No raw CSVs are bundled here.

The raw four-file export retains endpoint pairs that are necessary for constructing an entity graph. This project defines a fresh partition and must be evaluated separately from publications using the supplied reduced train/test files.

1. Verify all four SHA-256 file digests. Read 20 selected columns from each headerless 49-column file. Lowercase protocol, state and service. Trim label whitespace and combine Backdoor and Backdoors. Reject inconsistent attack labels, missing endpoints or invalid timestamps.
2. Remove repeated rows on the selected normalized columns, including timestamps and labels. The reference run excluded 508,373 such rows from 2,540,047. Counts differ from raw-dataset statistics because fields outside the projection do not participate in deduplication.
3. Hash the ordered endpoint pair and 12 model features using pandas. Exclude timestamps, ports and labels from this group key. Reserve every group that contains a Backdoors or Shellcode flow for the test set. Repeated profiles stay together even when their timestamps or ports differ.
4. For remaining groups, the group hash modulo 100 assigns buckets 0–64 to fitting, 65–79 to validation and 80–99 to testing. The explicit family reservation shifts the final proportions. Fit the feature imputer, transformations and model parameters using the fit partition only.
5. Use validation scores for normalization, detector thresholds and fusion selection. Evaluate the frozen system on the test partition. Normal events are reused in both the known and unseen breakdowns. Only the overall results count every event once.

| Partition | Benign | Attack | Total |
|---|---:|---:|---:|
| Fit | 1,262,407 | 51,324 | 1,313,731 |
| Validation | 291,598 | 13,334 | 304,932 |
| Test | 384,845 | 28,166 | 413,011 |

The measured numbers below describe the initial reference model. For a newly packaged model, use the co-located report in the artifacts directory. The seed controls model fitting and graph sampling. It does not change the group partition. Change the held families for a separate sensitivity experiment. Never tune a model on the reference test scores.

## Detection models

**XGBoost.** The feature vector contains duration, byte counts, packet counts, TTL and loss for each direction, protocol, connection state and service. Apply training medians, log1p and clipped min–max scaling to numerical values, then one-hot encode categories with at most 16 groups per categorical field. The model uses 85 histogram tree rounds with maximum depth 7. Its raw detection score is one minus the predicted probability of Normal. Raw IPs, ports, event times and target fields are excluded from the tree inputs.

**Isolation Forest.** Fit 100 trees on unlabeled training features using 512 rows per tree. Negate `score_samples` so larger values indicate greater isolation. The forest sees the training mixture, which includes attacks. Its labels are used only during subsequent threshold selection and evaluation. Its anomaly score is not an attack probability.

**GraphSAGE.** The reference graph uses 404,025 training flows from buckets 0–19. Its nodes are IPs and protocol/service pairs. Each interaction links source to destination and both to the service. Nodes encode type, counts of incoming, outgoing and served flows, degree and service-neighbor count. The two GraphSAGE layers concatenate a node's features with the mean of at most 32 sampled neighbors and learn 32- and 16-dimensional representations. The edge classifier receives three embeddings and four log-frequency statistics for the observed pairs and triple.

The remaining 909,706 training events teach the edge classifier using weighted binary cross-entropy. Repeated triples share a logit, so aggregating their counts and positive fractions preserves this objective. New nodes start from an isolated fallback for their entity type. Inference uses the frozen graph. Incoming alerts cannot change the baseline. Host, process and user fields are optional search context from correlated records. The network dataset does not provide training evidence for independent host or application attacks.

## Risk and explanation

The validation-set extrema scale each raw score to [0,1]. Clip future values outside those bounds. Search all 36 positive triples in 0.1 increments that sum to 1. For each detector and weighted combination, select the threshold that maximizes validation F1 under a 1% validation false-positive ceiling. Tied scores are always handled together. The ceiling is a design setting and does not guarantee a future false-positive rate.

The reference combination was `0.70 × XGBoost + 0.10 × Isolation Forest + 0.20 × GraphSAGE`. Flag risk at or above 0.565274 (rounded here). The runtime uses the stored full-precision threshold. Each event records raw and normalized values, weights, contributions, independent threshold crossings, the graph's reference count and the closed-set classification. This explains the fusion decision at model level. It does not establish malicious intent.

## Evaluation and interpretation

Precision is TP/(TP+FP), recall is TP/(TP+FN), F1 is 2TP/(2TP+FP+FN) and the false-positive rate is FP/(FP+TN). AP is average precision across ranked scores. In the [reference results](experiments/RESULTS.md) the ensemble produced 25,735 true positives, 1,725 false positives, 383,120 true negatives and 2,431 false negatives.

The ensemble flagged 1,886/1,937 Backdoors flows and 1,083/1,511 Shellcode flows. Of the 479 held-out misses, 428 were Shellcode. The graph saw only 49 IP nodes and 47 service nodes. The same lab endpoints can occur across partitions. Network identity shortcuts, repeated patterns and capture conditions limit external validity. A chronological split, disjoint host evaluation and deployment-specific calibration are necessary before operational deployment.

The timing experiment runs after fitting. It scores test batches of up to 8,192 and then 105 single flows, discarding five warm-ups. The figures exclude parsing raw CSVs, transport, persistence, Elastic indexing and dashboard rendering. Peak memory is sampled from process RSS every 200 ms. The [JSON report](experiments/reference.json) records versions, class counts, CPU time, input hashes and the code commit. Wall times depend on the runner.

## Demonstration sequence

1. Open Evaluation and compare precision and recall for all flows. Switch to the withheld subset and explain why the family names cannot be predicted.
2. In Monitor, load synthetic inputs or replay test flows. Sort by highest risk and select an event. Sum the three displayed contributions and compare with the risk threshold.
3. In Kibana, filter by a source IP and review the underlying event. Show both timestamp fields and the explanation.
4. Close Elasticsearch temporarily in the isolated lab and submit fresh IDs. Confirm that the local count grows. Restore the same index and observe queued records being acknowledged.

Do not present synthetic demonstration records as evaluated data. Keep the original run's JSON and results together. Training a new model creates separate measurements in the local artifacts directory.
