#!/usr/bin/env python3
"""Report a newer upstream engine release than the one recorded in UPSTREAM.md.

Read-only. Exit 0 means current, 1 means an update is available, 2 means the
check itself failed. A vulnerability scan can miss fixes that are already
public, so this compares releases instead of advisories.
"""
import json
import os
import pathlib
import re
import sys
import urllib.request

RELEASES = "https://api.github.com/repos/keycloak/keycloak/releases?per_page=50"
VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)\Z")


def parse(tag):
    match = VERSION.match(tag) if isinstance(tag, str) else None
    return tuple(map(int, match.groups())) if match else None


def pinned(text):
    tags = re.findall(r"^- Tag: (\S+)$", text, re.MULTILINE)
    if len(tags) != 1 or not parse(tags[0]):
        raise ValueError("UPSTREAM.md must record exactly one release tag")
    return parse(tags[0])


def newer(current, releases):
    """Published stable releases above current, oldest first."""
    if not isinstance(releases, list):
        raise ValueError("Unexpected release list")
    stable = {parse(r.get("tag_name")) for r in releases if not r.get("draft") and not r.get("prerelease")} - {None}
    # An empty or stale answer must not look like good news.
    if not stable or max(stable) < current:
        raise ValueError("Release list does not include the pinned version or later")
    return sorted(v for v in stable if v > current)


def fetch():
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "goreecloud-identity-release-check"}
    if os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    with urllib.request.urlopen(urllib.request.Request(RELEASES, headers=headers), timeout=20) as response:
        return json.load(response)


def main():
    root = pathlib.Path(__file__).resolve().parents[1]
    show = lambda v: ".".join(map(str, v))
    try:
        current = pinned((root / "UPSTREAM.md").read_text())
        found = newer(current, fetch())
    except (OSError, ValueError, AttributeError) as error:
        print(f"Release check failed: {type(error).__name__}. This does not mean the engine is current.")
        return 2
    if not found:
        print(f"Engine {show(current)} is the newest upstream release.")
        return 0
    print(f"Engine {show(current)} is behind upstream. Review the security notes for:")
    for version in found:
        print(f"  https://github.com/keycloak/keycloak/releases/tag/{show(version)}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
