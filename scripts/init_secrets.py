"""Initialize three private, independent key files without printing their contents."""

from __future__ import annotations

import argparse
import base64
import os
import secrets
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    names = ("signing_key", "cookie_key", "fernet_key")
    os.umask(0o077)
    args.directory.mkdir(mode=0o700, exist_ok=True)
    if any((args.directory / name).exists() for name in names):
        parser.exit(1, "Existing key file detected. Choose a new directory.\n")
    for name in names:
        with (args.directory / name).open("xb") as handle:
            handle.write(base64.urlsafe_b64encode(secrets.token_bytes(32)) + b"\n")


if __name__ == "__main__":
    main()
