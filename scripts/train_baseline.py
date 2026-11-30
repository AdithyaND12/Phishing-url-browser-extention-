"""CLI script to train the baseline phishing classifier."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishing_checker.train import train_and_register


def main() -> None:
    result = train_and_register()
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

