"""
The sensor (C++) and the alert Lambda (Python) must agree on names and times.
These tests read both programs as text, so a renamed field is noticed here and not
weeks later on a sensor that nobody is looking at.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIRMWARE = ROOT / "firmware" / "WIDS_ESP32"
SENSOR = "\n".join((FIRMWARE / f).read_text(encoding="utf-8") for f in ("WIDS_ESP32.ino", "health.h"))
HANDLER = (ROOT / "cloud" / "lambda" / "lambda_function.py").read_text(encoding="utf-8")
COMMON = (ROOT / "cloud" / "shared" / "wids_common.py").read_text(encoding="utf-8")

# d["near"]["mac"] = ...  and  putText(o, "dn", ...)
SENT = {name for path in re.findall(r'\b(?:d|o|c|doc)((?:\["\w+"\])+)', SENSOR) for name in re.findall(r"\w+", path)}
SENT |= set(re.findall(r'putText\([^;]*?, "(\w+)"', SENSOR))
MESSAGES = HANDLER.split("def _handle_http")[0]        # after that it is about HTTP, not about the message
OLD_SENSOR_ONLY = {"ts", "bssid", "devices"}
OWN_NOTES = {"came"}                                   # the cloud adds this to the list of connected devices by itself


class Contract(unittest.TestCase):
    def test_the_search_finds_the_fields(self):
        self.assertGreater(len(SENT), 40)
        self.assertLessEqual({"event", "hosts", "dn", "ut", "age", "crash", "calls"}, SENT)

    def test_everything_the_sensor_sends_is_read(self):
        self.assertEqual({f for f in SENT if f'"{f}"' not in HANDLER}, set())

    def test_everything_the_cloud_expects_is_sent(self):
        expected = set(re.findall(r'\b(?:event|own|near|h)\.get\("(\w+)"', MESSAGES))
        for group in re.findall(r"for \w+ in \(([^)]*)\)", MESSAGES):
            expected |= set(re.findall(r'"(\w+)"', group))
        expected |= set(re.findall(r'"(\w\w)": \d+', HANDLER.split("FACTS = ")[1].split("}")[0]))
        self.assertGreater(len(expected), 30)
        self.assertEqual(expected - SENT - OLD_SENSOR_ONLY - OWN_NOTES, set())

    def test_every_message_and_every_restart_reason_is_known(self):
        for kind in ("heartbeat", "device_online", "deauth_flood", "evil_twin", "test_trigger"):
            self.assertIn(f'"{kind}"', SENSOR)
            self.assertIn(f'"{kind}"', HANDLER)
        reasons = set(re.findall(r'g_boot\.reason = "(\w+)"', SENSOR)) | set(re.findall(r'restartBecause\("(\w+)"\)', SENSOR))
        explained = set(re.findall(r'"(\w+)":', COMMON.split("RESTARTS = {")[1].split("\n}")[0]))
        self.assertGreater(len(reasons), 7)
        self.assertEqual(reasons - explained, {"other"})

    def test_every_reason_of_a_failed_upload_is_known(self):
        words = set(re.findall(r'setTrouble\("(\w+)', SENSOR))
        known = set(re.findall(r'"(\w+)":', COMMON.split("_TROUBLE = {")[1].split("\n}")[0]))
        self.assertGreater(len(words), 5)
        self.assertEqual(words, known)

    def test_the_waiting_times_fit_into_each_other(self):
        lambda_ms = int(re.search(r"Timeout: (\d+) seconds", HANDLER).group(1)) * 1000
        connect = int(re.search(r"setConnectTimeout\((\d+)\)", SENSOR).group(1))
        handshake = int(re.search(r"setHandshakeTimeout\((\d+)\)", SENSOR).group(1)) * 1000
        answer = int(re.search(r"https\.setTimeout\((\d+)\)", SENSOR).group(1))
        watchdog = int(re.search(r"WATCHDOG_MS\s+(\d+)", SENSOR).group(1))
        self.assertGreater(answer, lambda_ms, "the sensor would give up while the Lambda is still working")
        self.assertLessEqual(answer, 65535, "HTTPClient keeps this number in 16 bits")
        self.assertLess(connect + handshake + connect + answer + 30000, watchdog, "a slow upload would look like a hang")


if __name__ == "__main__":
    unittest.main()
