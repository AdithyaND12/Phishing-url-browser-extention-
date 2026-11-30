"""CLI script to retrain the model (with optional preview before activation) or activate a version."""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishing_checker.train import activate_model, train_and_register


def main() -> None:
    parser = argparse.ArgumentParser(description="Train or activate a phishing URL classifier version.")
    parser.add_argument("--version-prefix", default="v1.0.0", help="Version prefix for the new model.")
    parser.add_argument("--artifact-name", default=None, help="Optional fixed artifact filename in artifacts/.")
    parser.add_argument("--preview", action="store_true", help="Train and print metrics without activating.")
    parser.add_argument("--activate", default=None, help="Activate an existing model version by name.")
    args = parser.parse_args()

    if args.activate:
        result = activate_model(args.activate)
    else:
        result = train_and_register(
            version_prefix=args.version_prefix,
            activate=not args.preview,
            artifact_filename=args.artifact_name,
        )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
