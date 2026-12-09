#!/usr/bin/env python3
"""Drops everything before the first screen clear from an asciinema v2 cast.

record.sh clears the screen after the sudo prompt, so this removes the prompt
from the recording and starts the timeline at the clear.
"""
import json
import sys

CLEAR = "\x1b[2J"


def trim(lines):
    header, events = lines[0], [json.loads(line) for line in lines[1:] if line.strip()]
    cut = next((i for i, e in enumerate(events) if e[1] == "o" and CLEAR in e[2]), None)
    if cut is None:
        return lines
    t0 = events[cut][0]
    events = [[round(e[0] - t0, 6)] + e[1:] for e in events[cut:]]
    events[0][2] = events[0][2].split(CLEAR, 1)[1]
    return [header] + [json.dumps(e) for e in events]


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path) as f:
        lines = f.read().splitlines()
    with open(path, "w") as f:
        f.write("\n".join(trim(lines)) + "\n")
