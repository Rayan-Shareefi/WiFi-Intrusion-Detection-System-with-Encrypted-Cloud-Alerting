"""
preview_dashboard.py — the dashboard on this PC, with made-up devices.

    python tools/preview_dashboard.py          a home with the current sensor program
    python tools/preview_dashboard.py --old    the same home with the first sensor program

Then open http://localhost:8787 (with --old: 8788) and use the token  preview .

Nothing is sent to AWS. Made-up sensor messages go through the real alert handler, and the
page is served by the real dashboard function; only the AWS services are stand-ins (tests/fake_aws.py).
"""

import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qsl, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tests"))
from fake_aws import Aws  # noqa: E402

PORT = 8788 if "--old" in sys.argv else 8787
ROUTER, SENSOR, NEIGHBOUR = "60:3D:29:00:00:01", "24:0A:C4:00:00:02", "82:AA:BB:00:00:03"
LAPTOP, LAPTOP_CABLE, CONSOLE = "38:7A:0E:00:00:04", "30:9C:23:00:00:05", "04:F7:78:00:00:06"
TV, DAD, DAD_NEW, GUEST = "A8:16:B2:00:00:07", "2A:10:00:00:00:08", "BE:10:00:00:00:09", "3E:10:00:00:00:0A"
IPHONE, REDMI, PLUG = "56:10:00:00:00:0B", "92:10:00:00:00:0C", "70:10:00:00:00:0D"
HOUR, DAY = 3600, 86400
# The hours of the day at which these are not connected. Everything else always is.
AWAY = {DAD: range(7, 16), DAD_NEW: range(7, 16), LAPTOP: range(1, 9), TV: range(0, 17), CONSOLE: [*range(0, 20), 23]}


def host(mac, last, **more):
    return dict(m=mac, i=f"192.168.1.{last}", s=more.pop("s", 7), **more)


HOME = [host(ROUTER, 1), host(LAPTOP, 17, wn="GAMING-PC"), host(LAPTOP_CABLE, 6, wn="GAMING-PC"), host(CONSOLE, 20),
        host(TV, 21, us="Linux/4.4 UPnP/1.0 webOS TV", ut="renderer"), host(IPHONE, 23, dn="iPhone", do="1,121,3,6,15,108,114,119,252"),
        host(PLUG, 30, s=400)]


def fill(aws, old):
    """Live through a few days in a moment."""
    clock = [int(time.time()) - 4 * DAY]
    quiet = mock.patch("builtins.print", lambda *a, **k: None)
    with mock.patch("time.time", lambda: clock[0]), quiet:
        handler = aws.load("wids-alert-handler", MAKER_LOOKUP="off")
        send = lambda **m: handler.lambda_handler(dict(device="WIDS_ESP32", mac=ROUTER, **m), None)
        if old:
            send(event="heartbeat")
            for back, event, mac in ((3.9, "unknown_device", IPHONE), (3.2, "deauth_flood", NEIGHBOUR), (3.1, "deauth_flood", NEIGHBOUR),
                                     (2.4, "deauth_flood", NEIGHBOUR), (2.0, "unknown_device", GUEST)):
                clock[0] = int(time.time_ns() / 1e9 - back * DAY)
                handler.lambda_handler(dict(device="WIDS_ESP32", event=event, mac=mac, rssi=-57, channel=12, count=24), None)
            clock[0] = int(time.time_ns() / 1e9) - 300
            handler.lambda_handler(dict(event="device_list", devices=[LAPTOP, GUEST, DAD, DAD_NEW, REDMI, CONSOLE, IPHONE]), None)
            send(event="heartbeat")
            return

        def report(*hosts, event="heartbeat", **more):
            hour = time.localtime(clock[0]).tm_hour
            here = [h for h in (*HOME, *hosts) if hour not in AWAY.get(h["m"], ())]
            base = dict(v=2, aps=[ROUTER], rssi=-51, channel=12, boot="power", up=clock[0] - started[0], sweeps=5, gw="192.168.1.1", sw="2.0", restarts=1,
                        heap=131000, block=86000, rejoins=0, offwifi=0, fails=0, self=dict(mac=SENSOR, ip="192.168.1.50"), hosts=here)
            send(event=event, **{**base, **more})

        def days(n, *hosts):
            end = clock[0] + int(n * DAY)
            while clock[0] < end:
                clock[0] += 900
                report(*hosts)

        started = [clock[0]]
        dad, dad_new = host(DAD, 22, dn="Dads-Galaxy-S23", dv="android-dhcp-14"), host(DAD_NEW, 25, dn="Dads-Galaxy-S23", dv="android-dhcp-14")
        report(dad, host(REDMI, 40, dn="Redmi-Note-12"), event="device_online")
        days(1.2, dad, host(REDMI, 40, dn="Redmi-Note-12"))                   # a visitor, gone since then
        for mac, name in ((DAD, "Dad's phone"), (LAPTOP, "My PC")):
            aws.table.items[("DEV", int(mac.replace(":", ""), 16))]["name"] = name
        clock[0] += 3 * HOUR                                                  # a power cut
        started[0] = clock[0]
        report(dad_new, event="device_online", ran=103000, step="listen", restarts=2)
        days(0.8, dad_new)
        handler.lambda_handler(dict(device="WIDS_ESP32", event="evil_twin", v=2, mac=NEIGHBOUR, enc="WPA2", rssi=-71, channel=6, count=1), None)
        days(0.9, dad_new)
        flood = dict(event="deauth_flood", v=2, target="FF:FF:FF:FF:FF:FF", secs=5, router_rssi=-51, channel=12, age=20)
        send(**flood, count=640, rssi=-74)                                    # somebody else
        days(0.6, dad_new)
        send(**flood, count=180, rssi=-53)                                    # the router itself
        while clock[0] < time.time_ns() / 1e9 - 200:
            clock[0] += 900 if time.time_ns() / 1e9 - clock[0] > 1200 else 120
            report(dad_new)
        clock[0] = int(time.time_ns() / 1e9) - 25
        report(dad_new, host(GUEST, 41, dn="Pixel-8", dv="android-dhcp-15", j=12), near=dict(mac=NEIGHBOUR, n=24))


def main():
    aws = Aws()
    fill(aws, "--old" in sys.argv)
    page = aws.load("wids-dashboard", DASH_TOKEN="preview")

    class Web(BaseHTTPRequestHandler):
        def answer(self):
            url = urlsplit(self.path)
            size = int(self.headers.get("content-length") or 0)
            r = page.lambda_handler({"requestContext": {"http": {"method": self.command}}, "queryStringParameters": dict(parse_qsl(url.query)) or None,
                                     "headers": {k.lower(): v for k, v in self.headers.items()}, "body": self.rfile.read(size).decode() if size else None}, None)
            body = r["body"].encode()
            self.send_response(r["statusCode"])
            for k, v in r["headers"].items():
                self.send_header(k, v)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = answer

        def log_message(self, *a):
            pass

    print(f"http://localhost:{PORT}   token: preview", flush=True)
    HTTPServer(("127.0.0.1", PORT), Web).serve_forever()


if __name__ == "__main__":
    main()
