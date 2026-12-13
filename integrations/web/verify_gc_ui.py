"""Verify the complete CSS and license inputs against an immutable GC UI pin."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

PIN = Path(__file__).with_name("gc-ui-pin.json")


def verify_checkout(root, pin=None):
    root = Path(root).resolve(strict=True)
    pin = json.loads(PIN.read_text()) if pin is None else pin
    actual = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
    if actual != pin["commit"]:
        raise ValueError("GC UI checkout does not match the reviewed commit")
    for name, expected in pin["files"].items():
        file = root / name
        if file.is_symlink() or not file.is_file() or not file.resolve().is_relative_to(root):
            raise ValueError("Invalid GC UI file: " + name)
        b = file.read_bytes()
        blob = hashlib.sha1(b"blob " + str(len(b)).encode() + b"\0" + b).hexdigest()
        if blob != expected["git_blob"] or hashlib.sha256(b).hexdigest() != expected["sha256"]:
            raise ValueError("GC UI source mismatch: " + name)
    return actual


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    args = parser.parse_args()
    print("Verified GC UI CSS and license at", verify_checkout(args.checkout))
