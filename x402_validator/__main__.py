"""Allow running with `python3 -m x402_validator`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
