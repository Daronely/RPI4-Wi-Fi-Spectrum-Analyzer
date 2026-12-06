#!/usr/bin/env python3
"""Anonymize wpa_supplicant scan output or an analyzer log for committing.

Usage:
    anonymize.py scan <in> <out>    SCAN_RESULTS text (header + tab-separated rows)
    anonymize.py log  <in> <out>    wifi-analyzer log (with the logged STATUS reply)

Every MAC-shaped token becomes a stable, locally administered
02:00:00:xx:xx:xx address, numbered in first-seen order. In scan mode the SSID
column becomes net-NN (first-seen order; an empty SSID stays empty). In log
mode the values of ssid=, bssid=, address=, p2p_device_address= and uuid= are
replaced, and ip_address= lines are dropped. An SSID quoted inside another
line, as ssid="...", SSID "...", SSID='...' or SSID '...', becomes net-NN too,
the same name as in the STATUS reply. These forms match in any letter case and
also after another word ending in ssid (previous-ssid='...'); a name in any
other form is left as it is, so check the result by eye. Each line keeps its
own ending (LF or CRLF). The same input always gives the same output.
"""

import re
import sys

MAC_RE = re.compile(r"\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b", re.IGNORECASE)
KEY_RE = re.compile(r"^(ssid|bssid|address|p2p_device_address|uuid)=(.*)$")
# SSIDs inside other lines, quoted as wpa_supplicant prints them in events and
# messages: ssid="..." in CTRL-EVENT-SSID-*, SSID "...", and SSID='...' or
# SSID '...' when associating; any letter case. Its encoder escapes '"' and
# '\\' with a backslash but leaves "'" alone, so a double-quoted name (group 1)
# ends at the first unescaped '"', and a single-quoted one (group 2) at the
# last "'" on the line (a line carries one SSID). One pattern, so names on a
# line are numbered left to right.
INLINE_SSID_RE = re.compile(
    r"""\bssid[ =](?:"((?:[^"\\]|\\.)*)"|'(.*)')""", re.IGNORECASE)


def first_seen(table, key):
    """The 1-based number of key in table, in first-seen order."""
    return table.setdefault(key, len(table) + 1)


class Mapper:
    """Stable first-seen mappings for MACs, SSIDs and UUIDs."""

    def __init__(self):
        self.macs = {}
        self.ssids = {}
        self.uuids = {}

    def mac(self, value):
        """A locally administered MAC for value (case-insensitive)."""
        n = first_seen(self.macs, value.lower())
        return "02:00:00:%02x:%02x:%02x" % ((n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF)

    def ssid(self, value):
        """net-NN for value; an empty (hidden) SSID stays empty."""
        return "net-%02d" % first_seen(self.ssids, value) if value else ""

    def uuid(self, value):
        """A zero UUID numbered for value."""
        return "00000000-0000-0000-0000-%012d" % first_seen(self.uuids, value)

    def macs_in(self, text):
        """text with every MAC-shaped token mapped."""
        return MAC_RE.sub(lambda m: self.mac(m.group(0)), text)


def split_lines(text):
    """text's lines as (line, ending) pairs, ending being "\\r\\n", "\\n" or
    "" (a last line without one). Each line keeps its own ending, so a dropped
    line takes only its own with it."""
    pairs = []
    for chunk in re.findall(r"[^\n]*\n|[^\n]+$", text):
        ending = "\r\n" if chunk.endswith("\r\n") else "\n" if chunk.endswith("\n") else ""
        pairs.append((chunk[:len(chunk) - len(ending)], ending))
    return pairs


def join_lines(pairs):
    """The inverse of split_lines()."""
    return "".join(line + ending for line, ending in pairs)


def anonymize_scan(text, mapper):
    """Anonymize SCAN_RESULTS text; the header line is kept as is."""
    lines = split_lines(text)
    out = lines[:1]
    for line, ending in lines[1:]:
        fields = line.split("\t")
        if len(fields) >= 5:
            fields[4] = mapper.ssid("\t".join(fields[4:]))
            fields = fields[:5]
        out.append((mapper.macs_in("\t".join(fields)), ending))
    return join_lines(out)


def inline_ssid(m, mapper):
    """An INLINE_SSID_RE match with its quoted name mapped."""
    g = 1 if m.group(1) is not None else 2
    return m.string[m.start():m.start(g)] + mapper.ssid(m.group(g)) + m.string[m.end(g):m.end()]


def anonymize_log(text, mapper):
    """Anonymize an analyzer log, including the STATUS reply it logs."""
    out = []
    for line, ending in split_lines(text):
        if line.startswith("ip_address="):
            continue
        m = KEY_RE.match(line)
        if m:
            key, value = m.groups()
            if key == "ssid":
                value = mapper.ssid(value)
            elif key == "uuid":
                value = mapper.uuid(value)
            else:
                value = mapper.mac(value) if MAC_RE.fullmatch(value) else "02:00:00:00:00:00"
            out.append(("%s=%s" % (key, value), ending))
            continue
        line = INLINE_SSID_RE.sub(lambda m: inline_ssid(m, mapper), line)
        out.append((mapper.macs_in(line), ending))
    return join_lines(out)


def main(argv):
    """anonymize.py scan|log <in> <out>; returns the exit code."""
    if len(argv) != 4 or argv[1] not in ("scan", "log"):
        sys.stderr.write(__doc__)
        return 2
    mode, src, dst = argv[1:]
    with open(src, encoding="utf-8", errors="surrogateescape", newline="") as f:
        text = f.read()
    fn = anonymize_scan if mode == "scan" else anonymize_log
    result = fn(text, Mapper())
    with open(dst, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
        f.write(result)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
