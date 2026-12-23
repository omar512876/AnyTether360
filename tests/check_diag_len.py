#!/usr/bin/env python3
"""v8.2: worst-case length check for split diag/TX/publish
log lines. The plugin log buffer truncates at 511 bytes;
the old single v7.3 diag line exceeded it and lost its
tail on hardware. Parse aw_plugin_log format strings for
the named lines and estimate worst-case rendered length:
%u=10, %d/%i=11, %x/%X with width as written (else 8),
%c=1, %s=15 (bounded IP strings tpi/tti are char[16]).
Assert every named line renders <511 bytes."""
import pathlib
import re
import sys

SRC = pathlib.Path(__file__).resolve().parent.parent / \
    "shell/plugin/anytether_plugin.c"
WANTED = ("v7.3 diag", "netstack: tx queued",
          "netstack: tx actions", "ui: publish summary")
LIMIT = 511


def worst(fmt):
    total = 0
    i = 0
    while i < len(fmt):
        if fmt[i] != "%":
            total += 1
            i += 1
            continue
        m = re.match(r"%(0?\d*)([udixXcs%])", fmt[i:])
        assert m, fmt[i:i + 12]
        width = int(m.group(1)) if m.group(1) else 0
        conv = m.group(2)
        if conv == "%":
            total += 1
        elif conv == "u":
            total += max(width, 10)
        elif conv in "di":
            total += max(width, 11)
        elif conv in "xX":
            total += max(width, 8)
        elif conv == "c":
            total += 1
        elif conv == "s":
            total += 15
        i += m.end()
    return total


def main():
    text = SRC.read_text()
    fmts = re.findall(r'aw_plugin_log\("((?:[^"\\]|\\.)*)"',
                      text)
    checked = 0
    failures = 0
    for fmt in fmts:
        if not any(w in fmt for w in WANTED):
            continue
        checked += 1
        n = worst(fmt)
        status = "ok" if n < LIMIT else "FAIL"
        if n >= LIMIT:
            failures += 1
        print("diag-len %s %d/%d %s" %
              (status, n, LIMIT, fmt[:60]))
    if checked < 6:
        print("diag-len FAIL only %d named lines found" %
              checked)
        failures += 1
    print("check_diag_len: %d lines, %d failures" %
          (checked, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
