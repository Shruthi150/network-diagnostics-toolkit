"""Allow running the toolkit via `python -m netdiag`."""

from netdiag.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
