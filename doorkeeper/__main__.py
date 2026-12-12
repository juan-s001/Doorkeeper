"""Package entrypoint so `python3 -m doorkeeper <cmd>` works."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
