"""
build_demo.py — makes the public demo (webapp/demo/index.html) from the real app.

    python tools/build_demo.py

The demo is the page the real dashboard shows (webapp/index.html), with a made-up home. The
made-up sensor messages go through the real cloud functions, so every text in the demo is
what they would really say. In the browser, tools/demo_cloud.js answers instead of the cloud.
Run this again after every change of the app; tests/test_demo.py notices when it was forgotten.
"""

import base64
import hashlib
import json
import sys
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from fake_aws import Aws  # noqa: E402

DEMO = ROOT / "webapp" / "demo" / "index.html"
MINUTE, HOUR, DAY = 60, 3600, 86400
END = 1_800_000_000           # the moment the sample home is frozen; the page moves it to today

# The first half of an address names a real maker, the rest is made up.
ROUTER, SENSOR, TWIN = "A0:F3:C1:00:00:01", "24:0A:C4:00:00:02", "82:AA:BB:00:00:03"
SAM, IPHONE, PIXEL, REDMI = "2A:10:00:00:00:04", "56:10:00:00:00:05", "3E:10:00:00:00:06", "92:10:00:00:00:07"
LAPTOP, TV, SPEAKER, LAMP = "7C:B2:7D:00:00:08", "A8:16:B2:00:00:09", "F4:F5:D8:00:00:0A", "A4:CF:12:00:00:0B"
CONSOLE, PRINTER = "04:F7:78:00:00:0C", "3C:D9:2B:00:00:0D"
IPHONE_NOW = "4A:10:00:00:00:0E"      # the same iPhone, today on the other WiFi name of the router
NAMES = {SAM: "Sam's phone", LAPTOP: "My laptop", TV: "Living room TV", SPEAKER: "Kitchen speaker", LAMP: "Hall light"}
# For the week view: out of the house from-until on working days, or only switched on from this hour.
WEEK = {SAM: {"away": [8, 16]}, IPHONE: {"away": [7, 14]}, IPHONE_NOW: {"away": [7, 14]}, LAPTOP: {"evening": 9}, TV: {"evening": 17}, CONSOLE: {"evening": 19}}


def device(mac, last, since=None, **facts):
    """A device in a report; since = it joined this long before the end."""
    return dict(m=mac, i=f"192.168.1.{last}", s=facts.pop("s", 4), joined=since and END - since, **facts)


# (from, until, device): how long before the end it was connected
HOME = [
    (9 * DAY, 0, device(SAM, 21, 3 * HOUR + 10 * MINUTE, dn="Galaxy-S23", dv="android-dhcp-14")),
    (9 * DAY, 5 * HOUR + 26 * MINUTE, device(IPHONE, 22, dn="iPhone", do="1,121,3,6,15,108,114,119,252")),
    (5 * HOUR + 25 * MINUTE - 10, 0, device(IPHONE_NOW, 29, 5 * HOUR + 25 * MINUTE, dn="iPhone", do="1,121,3,6,15,108,114,119,252")),
    (9 * DAY, 0, device(LAPTOP, 23, 2 * HOUR + 40 * MINUTE, wn="LAPTOP-7QK2")),
    (9 * DAY, 0, device(TV, 24, 50 * MINUTE, us="Linux/4.4 UPnP/1.0 webOS TV", ut="renderer")),
    (9 * DAY, 0, device(SPEAKER, 25, mm="Google Home Mini", mt="googlecast")),
    (9 * DAY, 0, device(LAMP, 26, s=280)),
    (9 * DAY, 19 * HOUR, device(CONSOLE, 27)),
    (9 * DAY, 2 * DAY, device(PRINTER, 28, mm="HP DeskJet 2700", mt="ipp")),
    (3 * DAY + 5 * HOUR, 3 * DAY, device(REDMI, 40, dn="Redmi-Note-12", dv="android-dhcp-13")),
    (4 * MINUTE, 0, device(PIXEL, 41, 4 * MINUTE, dn="Pixel-8", dv="android-dhcp-15")),
]
FLOOD = dict(event="deauth_flood", v=2, target="FF:FF:FF:FF:FF:FF", secs=5, router_rssi=-51, channel=6, age=8)
ALERTS = {
    2 * DAY + 7 * HOUR: dict(FLOOD, count=160, rssi=-53),                                  # the router itself
    1 * DAY + 2 * HOUR: dict(event="evil_twin", v=2, mac=TWIN, enc="WPA2", rssi=-71, channel=11, count=1),
    3 * HOUR: dict(FLOOD, count=640, rssi=-74),                                            # an attack
}


def sample_home():
    """What the real dashboard function answers after nine days in the made-up home."""
    aws, clock = Aws(), [END - 9 * DAY]
    with mock.patch("time.time", lambda: clock[0]), mock.patch("builtins.print", lambda *a, **k: None):
        handler = aws.load("wids-alert-handler", MAKER_LOOKUP="off")

        def report(before, event="heartbeat"):
            clock[0] = END - before
            hosts = [{**{k: v for k, v in d.items() if k != "joined"}, **({"j": clock[0] - d["joined"]} if d["joined"] and d["joined"] <= clock[0] else {})}
                     for start, stop, d in HOME if start >= before >= stop]
            handler.lambda_handler(dict(
                device="WIDS_ESP32", event=event, v=2, sw="2.1", mac=ROUTER, aps=[ROUTER], rssi=-51, channel=6, gw="192.168.1.1", self=dict(mac=SENSOR, ip="192.168.1.50"),
                up=9 * DAY - before + 20, boot="power", restarts=0, rejoins=1, offwifi=40, fails=1, heap=131072, block=86016, sweeps=5,
                hosts=[dict(m=ROUTER, i="192.168.1.1", s=2), *hosts]), None)

        report(9 * DAY, "device_online")
        for mac, name in NAMES.items():
            aws.table.items[("DEV", int(mac.replace(":", ""), 16))]["name"] = name
        for before in sorted({*range(HOUR, 9 * DAY, HOUR), *ALERTS, *(t for s, u, _ in HOME for t in (s, u) if 0 < t < 9 * DAY)}, reverse=True):
            report(before)
            if before in ALERTS:
                handler.lambda_handler(dict(ALERTS[before], device="WIDS_ESP32", **({} if "mac" in ALERTS[before] else {"mac": ROUTER})), None)
        report(38)
        clock[0] = END
        page = aws.load("wids-dashboard", DASH_TOKEN="demo")
        ask = lambda: json.loads(page.lambda_handler(
            {"requestContext": {"http": {"method": "GET"}}, "queryStringParameters": {"data": "1"}, "headers": {"x-wids-token": "demo"}}, None)["body"])
        view = ask()
        same = {d["mac"]: d.pop("same_as") for d in aws.table.of("DEV") if "same_as" in d}
        view["devices"] = [dict(d, same=same.get(d["mac"], "")) for d in ask()["devices"]]     # one per address; demo_cloud.js joins them again
        aws.table.items = {k: v for k, v in aws.table.items.items() if k[0] != "DEV"}
        for alert, without in zip(view["alerts"], ask()["alerts"]):               # its text when the device was deleted
            if alert["event"] == "unknown_device":
                alert["gone"] = {k: without[k] for k in ("what", "line")}
    for d in view["devices"]:                     # demo_cloud.js works this out in the visitor's own time zone
        del d["hours"]
        d.update(WEEK.get(d["mac"], {}))
    return view


def build():
    """The whole page as text."""
    page = (ROOT / "webapp" / "index.html").read_text(encoding="utf-8")
    home = json.dumps(sample_home(), ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    cloud = f"\nconst HOME = {home};\n" + (ROOT / "tools" / "demo_cloud.js").read_text(encoding="utf-8")

    def swap(old, new):
        nonlocal page
        assert page.count(old) == 1, f"the app has changed: {page.count(old)} places for {old!r}"
        page = page.replace(old, new)

    swap(page[page.index("<!--"):page.index("-->") + 3],
         "<!--\n  WIDS Dashboard: PUBLIC LIVE DEMO with sample data. No login, nothing is sent anywhere.\n\n"
         "  Do not edit this file. It is made from the real app (webapp/index.html) by\n  python tools/build_demo.py\n-->")
    swap("<title>WIDS · Network Monitor</title>", "<title>WIDS Dashboard — Live Demo</title>")
    swap("</style>", ".demo{font-size:10px;font-weight:800;letter-spacing:1px;color:#0b1020;background:var(--warn);border-radius:6px;padding:4px 8px}\n"
                     "#refresh,#logout{display:none}\n</style>")
    swap('<button id="refresh"', '<span class="demo">DEMO</span>\n    <button id="refresh"')
    swap('<section id="dash" hidden>', '<section id="dash" hidden>\n    <div class="note">👋 This is a <b>public demo</b> with made-up devices. Open an alert, name a device, '
                                       'clear a list: reloading the page brings everything back. The real app shows live data and is protected by a token.</div>')
    swap("auto-refreshing every 15s", "sample data")
    script = page.split("<script>")[1].split("</script>")[0]
    allowed = " ".join("'sha256-" + base64.b64encode(hashlib.sha256(s.encode()).digest()).decode() + "'" for s in (cloud, script))
    swap('<meta charset="utf-8">', '<meta charset="utf-8">\n<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src ' + allowed
         + "; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'\">")
    swap("<script>\n'use strict';", "<script>" + cloud + "</script>\n<script>\n'use strict';")
    return page


if __name__ == "__main__":
    DEMO.write_text(build(), encoding="utf-8", newline="\n")
    print(f"{DEMO}  ({DEMO.stat().st_size // 1024} KB)")
