# Changelog

## 1.0.1 - 2026-12-04

- Reviewed thresholds on the fixed held-out split; raised the phishing threshold to 0.65 to reduce false alerts while retaining 0.9855 recall.
- Added confusion matrices to retraining metrics and published the model card.
- Clarified the warning page as a risk assessment and added a versioned source release.

## 1.0.0 - 2026-12-03

- Added Docker Compose packaging with persistent data/model volumes and a health check.
- Required an API key for verdict, list, and report APIs; protected the admin console with HTTP Basic authentication.
- Added per-client request limiting and HTTP(S) URL validation.
- Packaged the Chromium extension and documented install, configuration, retraining, and operations.
- Added security and input-validation tests.
