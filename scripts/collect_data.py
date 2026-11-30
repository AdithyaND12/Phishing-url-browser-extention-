"""CLI script to collect phishing and benign URLs into SQLite."""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishing_checker.collector import collect_all


def main() -> None:
    parser = argparse.ArgumentParser(description="Collect phishing and benign URLs from public feeds.")
    parser.add_argument("--phish-limit", type=int, default=2000, help="Max URLs per phishing feed.")
    parser.add_argument("--benign-limit", type=int, default=3000, help="Max URLs from top-sites list.")
    args = parser.parse_args()

    summary = collect_all(phish_limit=args.phish_limit, benign_limit=args.benign_limit)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()

