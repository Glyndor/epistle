#!/usr/bin/env python3
"""Write the release index that servers read to learn of a newer release.

`.github/release/releases.json` lists every release since the oldest supported
one: its version, the day it was published (`YYYY-MM-DD`), whether it fixes a
security problem and a short public note. The release being made must have its
entry, so that whether it fixes a security problem is always written down by
somebody; that entry may leave the date out, which is then today.

Usage:
  update_index.py <releases.json> <tag> <out-file>

The index is signed with the release key like every other release file. It runs
with `python3 -I` and needs nothing installed.
"""

import datetime
import json
import re
import sys
import time
from pathlib import Path

STABLE = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
MAX_NOTE = 300
MAX_BYTES = 256 * 1024


def numbers(version):
    match = STABLE.fullmatch(version) if isinstance(version, str) else None
    if not match:
        raise ValueError(f"{version!r} is not a release version of the form MAJOR.MINOR.PATCH")
    return tuple(int(part) for part in match.groups())


def entry(release, tagged, today):
    version = release.get("version")
    numbers(version)
    date = release.get("date") or (today if version == tagged else None)
    if not date:
        raise ValueError(f"{version} has no date")
    day = datetime.datetime.strptime(date, "%Y-%m-%d").replace(tzinfo=datetime.timezone.utc)
    if day.strftime("%Y-%m-%d") != date:
        raise ValueError(f"time data {date!r} does not match format '%Y-%m-%d'")
    security = release.get("security")
    if not isinstance(security, bool):
        raise ValueError(f"{version} does not say whether it fixes a security problem")
    note = release.get("note", "")
    if not isinstance(note, str) or len(note) > MAX_NOTE or not note.isprintable():
        raise ValueError(f"the note of {version} is not one line of at most {MAX_NOTE} characters")
    return {"version": version, "date": date, "released": int(day.timestamp()), "security": security, "note": note}


def index(source, tag, now):
    tagged = tag.removeprefix("v")
    numbers(tagged)
    today = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).strftime("%Y-%m-%d")
    releases = [entry(release, tagged, today) for release in source["releases"]]
    versions = [release["version"] for release in releases]
    if len(set(versions)) != len(versions):
        raise ValueError("a version is listed twice")
    if tagged not in versions:
        raise ValueError(f"{tagged} has no entry in the release list; add it, saying whether it fixes a security problem")
    releases.sort(key=lambda release: numbers(release["version"]))
    return {"latest": releases[-1]["version"], "date": today, "published": int(now), "releases": releases}


def main(argv):
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        source = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
        data = (json.dumps(index(source, argv[2], time.time()), sort_keys=True) + "\n").encode()
        if len(data) > MAX_BYTES:
            raise ValueError(f"the index is {len(data)} bytes, over {MAX_BYTES}; drop unsupported releases")
        Path(argv[3]).write_bytes(data)
    except (ValueError, KeyError, TypeError, AttributeError, OSError) as err:
        print(f"error: {err}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
