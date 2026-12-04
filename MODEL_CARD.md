# Model card: Phishing Link Checker v1.0.0

## Intended use

Classify HTTP(S) URLs as likely phishing or benign to help staff pause before opening suspicious links. This model is one risk signal; it is not a guarantee or a substitute for security review. Organization allow/block rules override the model.

## Model and features

The bundled `HistGradientBoostingClassifier` pipeline combines URL lexical/brand/TLD features with character n-gram features. It uses only URL text; it does not fetch or render the destination page. The artifact was serialized with scikit-learn 1.8.0, so that version is pinned in `requirements.txt` for reliable loading. The phishing decision threshold in release 1.0.1 is `0.65`.

## Data and evaluation

Training records in the packaged model's source database came from the PhiUSIIL Phishing URL Dataset, the OpenPhish feed, and the Tranco top-sites list. The local training database contained 237,985 labeled URL records: 100,139 phishing and 137,846 benign. Evaluation used a stratified, URL-level random 80/20 split with seed 42 (190,388 training and 47,597 test URLs). This is not a domain-disjoint or time-based split.

At threshold 0.65, the held-out confusion matrix (rows: actual benign/phishing; columns: predicted benign/phishing) is:

| Actual \ Predicted | Benign | Phishing |
|---|---:|---:|
| Benign | 27,495 | 74 |
| Phishing | 290 | 19,738 |

| Metric | Result |
|---|---:|
| Precision | 0.9963 |
| Recall | 0.9855 |
| F1 | 0.9909 |
| Accuracy | 0.9924 |

At the previous threshold of 0.60, the split produced 85 false positives and 278 false negatives. Raising to 0.65 reduced false positives by 11 and increased false negatives by 12; recall changed from 0.9861 to 0.9855, while F1 rounded to four decimal places remained 0.9909. Threshold choice therefore favors fewer false warnings with a small increase in missed phishing URLs. The release warning explains that the score is an automated risk assessment.

## Limitations and known weaknesses

- The random split can place URLs from the same domain or collection period on both sides, so these metrics may overstate performance on new domains and future threats.
- Public feeds and dataset labels can be stale, noisy, duplicated, or incomplete. Some benign records can resemble phishing URLs; URL-level false-positive review cannot establish whether a destination is safe today.
- The model cannot inspect page content, redirects, reputation changes, or compromised sites. It may miss phishing URLs that look ordinary and flag unusual legitimate URLs.
- Language, geographic, and TLD coverage is limited by the training data and hand-maintained feature lists.
- A phishing score is not a probability guarantee. Use block/allow controls and report suspicious false positives or misses for review.
