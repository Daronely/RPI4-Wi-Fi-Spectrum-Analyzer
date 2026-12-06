"""Tests for scripts/anonymize.py (run: python3 -m unittest discover -s tests/scripts)."""

import os
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCRIPT = os.path.join(ROOT, "scripts", "anonymize.py")
FIXTURES = os.path.join(ROOT, "tests", "fixtures", "scan")
MAC_RE = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", re.IGNORECASE)

# Synthetic: made-up addresses (12:34:56 is no vendor's prefix) and names.
SAMPLE_SCAN = (
    "bssid / frequency / signal level / flags / ssid\n"
    "12:34:56:AB:CD:EF\t2432\t-45\t[WPA2-PSK-CCMP][ESS]\tHome Net\n"
    "a4:91:b1:00:12:34\t5180\t-60\t[ESS]\t\n"
    "12:34:56:ab:cd:ef\t2432\t-46\t[ESS]\tHome Net\n"
)


def run(mode, text):
    """Run anonymize.py in mode on text (through temp files) and return its output."""
    with tempfile.TemporaryDirectory() as d:
        src, dst = os.path.join(d, "in"), os.path.join(d, "out")
        with open(src, "w", newline="") as f:
            f.write(text)
        subprocess.run([sys.executable, SCRIPT, mode, src, dst], check=True)
        with open(dst, newline="") as f:
            return f.read()


def data_rows(text):
    """The non-empty rows of scan text, without the header line."""
    return [l for l in text.split("\n")[1:] if l]


class AnonymizeScanTest(unittest.TestCase):
    def test_stable(self):
        with open(os.path.join(FIXTURES, "basic.txt"), newline="") as f:
            basic = f.read()
        self.assertEqual(run("scan", basic), run("scan", basic))

    def test_no_input_bssid_or_ssid_survives(self):
        out = run("scan", SAMPLE_SCAN)
        self.assertNotIn("12:34:56", out.lower())
        self.assertNotIn("a4:91:b1", out.lower())
        self.assertNotIn("Home Net", out)
        for mac in MAC_RE.findall(out):
            self.assertTrue(mac.startswith("02:00:00:"), mac)

    def test_same_mac_any_case_maps_once(self):
        rows = data_rows(run("scan", SAMPLE_SCAN))
        self.assertEqual(rows[0].split("\t")[0], rows[2].split("\t")[0])
        self.assertEqual(rows[0].split("\t")[4], "net-01")
        self.assertEqual(rows[1].split("\t")[4], "")   # hidden stays hidden

    def test_rows_still_parse(self):
        out = run("scan", SAMPLE_SCAN)
        self.assertEqual(len(data_rows(out)), len(data_rows(SAMPLE_SCAN)))
        for row in data_rows(out):
            self.assertEqual(len(row.split("\t")), 5)


class AnonymizeLogTest(unittest.TestCase):
    LOG = (
        "[2026-11-20 19:32:28.600] [INFO] [wifi_scanner.c:694] wpa_supplicant STATUS:\n"
        "bssid=12:34:56:ab:cd:ef\n"
        "ssid=Home Net\n"
        "ip_address=192.0.2.10\n"
        "address=dc:a6:32:01:02:03\n"
        "p2p_device_address=de:a6:32:01:02:03\n"
        "uuid=12345678-aaaa-bbbb-cccc-1234567890ab\n"
        "wpa_state=COMPLETED\n"
    )

    def test_identifiers_replaced(self):
        out = run("log", self.LOG)
        self.assertNotIn("Home Net", out)
        self.assertNotIn("192.0.2.10", out)
        self.assertNotIn("12345678-aaaa", out)
        self.assertIn("ssid=net-01\n", out)
        self.assertIn("bssid=02:00:00:00:00:01\n", out)     # mapped once, not twice
        self.assertIn("address=02:00:00:00:00:02\n", out)
        self.assertIn("wpa_state=COMPLETED", out)
        for mac in MAC_RE.findall(out):
            self.assertTrue(mac.startswith("02:00:00:"), mac)

    def test_ssids_inside_other_lines_replaced(self):
        # As wpa_supplicant prints them: '"' and '\\' escaped, "'" not.
        # Lab West comes up before Home Net, so separate numbering for events
        # and the STATUS reply would give Home Net a different name here.
        log = (self.LOG
               + "[2026-11-20 19:32:30.000] [DEBUG] [wifi_scanner.c:389] Monitor event: "
                 '<4>CTRL-EVENT-SSID-TEMP-DISABLED id=2 ssid="Lab West" auth_failures=1\n'
               + "[2026-11-20 19:32:30.100] [DEBUG] [wifi_scanner.c:389] Monitor event: "
                 '<4>CTRL-EVENT-SSID-TEMP-DISABLED id=0 ssid="Home Net" auth_failures=1 reason=WRONG_KEY\n'
               + "[2026-11-20 19:32:30.200] [DEBUG] [wifi_scanner.c:293] Drained stale event: "
                 "<3>Trying to associate with 12:34:56:ab:cd:ef (SSID='Lee's Workshop' freq=2437 MHz)\n"
               + "[2026-11-20 19:32:30.300] [DEBUG] [wifi_scanner.c:293] Drained stale event: "
                 "<3>Trying to associate with SSID 'Lee's Workshop'\n"
               + "[2026-11-20 19:32:30.400] [WARN] [wifi_scanner.c:602] Unexpected SCAN response: "
                 'CTRL-EVENT-SSID-REENABLED id=1 ssid="Back\\\\slash \\"Q\\""\n'
               + "[2026-11-20 19:32:30.500] [DEBUG] [wifi_scanner.c:389] Monitor event: "
                 '<3>CTRL-EVENT-SSID-REENABLED id=3 ssid="A\\x01East" ssid="Tail\\\\"\n'
               + "[2026-11-20 19:32:30.600] [DEBUG] [wifi_scanner.c:389] Monitor event: "
                 '<3>Network SSID "Home Net" not found\n')
        out = run("log", log)
        for name in ("Home Net", "Lab West", "Lee", "Workshop", "Back", "slash", "East", "Tail"):
            self.assertNotIn(name, out)
        self.assertIn('id=2 ssid="net-02" auth_failures=1', out)
        self.assertIn('id=0 ssid="net-01" auth_failures=1', out)     # the STATUS reply's name
        self.assertIn("associate with 02:00:00:00:00:01 (SSID='net-03' freq=2437 MHz)", out)
        self.assertIn("associate with SSID 'net-03'\n", out)
        self.assertIn('id=1 ssid="net-04"\n', out)
        self.assertIn('id=3 ssid="net-05" ssid="net-06"\n', out)
        self.assertIn('Network SSID "net-01" not found\n', out)
        for mac in MAC_RE.findall(out):
            self.assertTrue(mac.startswith("02:00:00:"), mac)

    def test_inline_ssids_numbered_left_to_right(self):
        out = run("log", "event SSID 'First' ssid=\"Second\"\n")
        self.assertEqual(out, "event SSID 'net-01' ssid=\"net-02\"\n")

    def test_crlf_lines_keep_their_endings(self):
        log = "ssid=Home Net\r\nbssid=12:34:56:ab:cd:ef\r\n"
        self.assertEqual(run("log", log), "ssid=net-01\r\nbssid=02:00:00:00:00:01\r\n")

    def test_mixed_line_endings_kept_per_line(self):
        log = "ssid=Home Net\r\nwpa_state=COMPLETED\nbssid=12:34:56:ab:cd:ef\r\nlast"
        self.assertEqual(run("log", log),
                         "ssid=net-01\r\nwpa_state=COMPLETED\nbssid=02:00:00:00:00:01\r\nlast")

    def test_dropped_last_line_leaves_the_previous_ending(self):
        self.assertEqual(run("log", "ssid=Home\r\nip_address=192.0.2.10"), "ssid=net-01\r\n")
        self.assertEqual(run("log", "ssid=Home\nip_address=192.0.2.10"), "ssid=net-01\n")
        self.assertEqual(run("log", "ssid=Home\r\nip_address=192.0.2.10\r\nwpa_state=X\n"),
                         "ssid=net-01\r\nwpa_state=X\n")


class AnonymizeScanLineEndingTest(unittest.TestCase):
    def test_mixed_endings_kept_per_row(self):
        scan = "header\r\n12:34:56:ab:cd:ef\t2412\t-40\t[ESS]\tA\n12:34:56:ab:cd:00\t2412\t-41\t[ESS]\tB\r\n"
        self.assertEqual(run("scan", scan), "header\r\n02:00:00:00:00:01\t2412\t-40\t[ESS]\tnet-01\n"
                                            "02:00:00:00:00:02\t2412\t-41\t[ESS]\tnet-02\r\n")

    def test_crlf_hidden_network_stays_hidden(self):
        # A hidden network's row ends in a tab; with CRLF its SSID field is
        # empty, not "\r", and it uses up no number: Office is net-02.
        crlf = (SAMPLE_SCAN + "a4:91:b1:00:12:35\t2412\t-70\t[ESS]\tOffice\n").replace("\n", "\r\n")
        rows = run("scan", crlf).split("\r\n")[1:-1]
        self.assertEqual([r.split("\t")[4] for r in rows], ["net-01", "", "net-01", "net-02"])


if __name__ == "__main__":
    unittest.main()
