"""Allow running dist-gate via `python -m dist_gate`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
