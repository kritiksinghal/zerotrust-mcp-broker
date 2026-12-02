"""Entry point shim for the root-level broker package."""

from __future__ import annotations

import sys
from collections.abc import Sequence
from pathlib import Path


def main(argv: Sequence[str] | None = None) -> int:
    """Load the broker CLI from the repository or container root."""
    candidates = (Path.cwd(), Path(sys.prefix).parent)
    for candidate in candidates:
        if (candidate / "mybroker" / "audit_cli.py").is_file():
            sys.path.insert(0, str(candidate))
            break
    else:
        raise RuntimeError("Could not find the mybroker package; run this command from the repository root")

    from mybroker.audit_cli import main as audit_main

    return audit_main(argv)
