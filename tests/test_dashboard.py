"""
test_dashboard.py — the dashboard's server side: who may look, what is shown, what can be changed?
"""

import base64
import hashlib
import json
import random
import re
import unittest
from unittest import mock

from fake_aws import ROOT, Aws
from wids_common import KINDS, TITLES

ROUTER, NEIGHBOUR, SENSOR = "60:3D:29:01:02:03", "82:AA:BB:CC:DD:EE", "24:0A:C4:01:02:03"
LAPTOP, CABLE, CONSOLE, PHONE, PHONE2 = "38:7A:0E:01:02:03", "30:9C:23:0A:0B:0C", "04:F7:78:01:02:03", "2A:01:02:03:04:05", "BE:01:02:03:04:06"
HOUR, DAY = 3600, 86400


class Case(unittest.TestCase):
    def setUp(self):
        self.now = 1_800_000_000
        for target, new in (("time.time", lambda: self.now), ("builtins.print", lambda *a, **k: None)):
            p = mock.patch(target, new)
            p.start()
            self.addCleanup(p.stop)
        self.aws = Aws()
        self.handler = self.aws.load("wids-alert-handler", MAKER_LOOKUP="off")
        self.page = self.aws.load("wids-dashboard")

    # -- the sensor's side --
    def send(self, /, **m):                                      # "self" is also a field of a report
        self.handler.lambda_handler(dict(device="WIDS_ESP32", **m), None)

    def report(self, /, *hosts, **more):
        base = dict(event="heartbeat", v=2, mac=ROUTER, aps=[ROUTER], rssi=-48, channel=12, up=100000, boot="power", sweeps=3, gw="192.168.1.1",
                    self={"mac": SENSOR, "ip": "192.168.1.50"}, hosts=[dict(m=ROUTER, i="192.168.1.1", s=3), *hosts])
        self.send(**{**base, **more})

    def host(self, mac, ip, **facts):
        return {"m": mac, "i": ip, "s": 5, **facts}

    # -- the browser's side --
    def call(self, method="GET", query=None, body=None, token="dash-secret", raw=None):
        event = {"requestContext": {"http": {"method": method}}, "queryStringParameters": query, "headers": {"x-wids-token": token} if token is not None else {}}
        if body is not None or raw is not None:
            event["body"] = raw if raw is not None else json.dumps(body)
        return self.page.lambda_handler(event, None)

    def view(self, **query):
        r = self.call(query={"data": "1", **query})
        self.assertEqual(200, r["statusCode"], r["body"])
        return json.loads(r["body"])

    def change(self, status=200, **body):
        r = self.call("POST", body=body)
        self.assertEqual(status, r["statusCode"], r["body"])
        return json.loads(r["body"])

    def device(self, mac, view=None):
        return next((d for d in (view or self.view())["devices"] if d["mac"] == mac), None)


class Door(Case):
    def test_the_page_is_public_the_data_is_not(self):
        r = self.call(token=None)
        self.assertEqual(200, r["statusCode"])
        self.assertIn("<title>WIDS", r["body"])
        for token in (None, "", "wrong", "dash-secret ", "ü", "DASH-SECRET"):
            self.assertEqual(401, self.call(query={"data": "1"}, token=token)["statusCode"], token)
            self.assertEqual(401, self.call("POST", body={"do": "forget", "mac": PHONE}, token=token)["statusCode"], token)

    def test_no_token_set_means_nobody_gets_in(self):
        self.page = self.aws.load("wids-dashboard", DASH_TOKEN="")
        self.assertEqual(401, self.call(query={"data": "1"}, token="")["statusCode"])

    def test_only_our_own_script_may_run(self):
        r = self.call()
        scripts = re.findall(r"<script>(.*?)</script>", r["body"], re.S)
        self.assertEqual((1, 1), (len(scripts), r["body"].count("<script")))
        policy = r["headers"]["content-security-policy"]
        self.assertIn("'sha256-" + base64.b64encode(hashlib.sha256(scripts[0].encode()).digest()).decode() + "'", policy)
        self.assertNotIn("\r", r["body"])                        # a browser counts line ends as \n, and so does the fingerprint
        self.assertNotRegex(policy, r"script-src[^;]*unsafe")
        self.assertNotRegex(r["body"], r"\son\w+=\"|innerHTML|insertAdjacentHTML|document\.write|eval\(")

    def test_nonsense_is_refused(self):
        self.report(self.host(PHONE, "192.168.1.21"))
        before = json.dumps(self.aws.table.of("DEV"), default=str)
        for raw in ("", "{", "[]", "null", "3", '"x"', "{}", '{"do":"save"}', '{"do":"save","mac":"x"}', '{"do":"nope","mac":"%s"}' % PHONE,
                    '{"do":"save","mac":"%s"}' % PHONE, '{"do":"save","mac":"%s","kind":"boat"}' % PHONE, "x" * 5000,
                    '{"do":"save","mac":"%s","blocked":true}' % PHONE, '{"do":"clear"}', '{"do":"clear","what":"all"}', '{"do":"clear","what":["devices"]}'):
            r = self.call("POST", raw=raw)
            self.assertEqual(400, r["statusCode"], raw[:60])
            self.assertTrue(json.loads(r["body"])["error"])
        self.assertEqual(before, json.dumps(self.aws.table.of("DEV"), default=str))

    def test_random_changes_never_crash_it(self):
        rnd = random.Random(3)
        self.report(*[self.host(m, "192.168.1.9") for m in (PHONE, PHONE2, LAPTOP, CONSOLE)])
        macs, junk = [PHONE, PHONE2, LAPTOP, CONSOLE, ROUTER, SENSOR, NEIGHBOUR], [None, True, False, "", 3, -1.5, [], {}, "x" * 99, "\x00", "🎮"]
        for _ in range(3000):
            body = {"do": rnd.choice(["save", "save", "save", "forget", "mine", "clear"]), "mac": rnd.choice(macs)}
            for f in rnd.sample(["name", "kind", "same_as", "mine", "what", "keep"], rnd.randint(0, 5)):
                body[f] = rnd.choice(junk + macs + ["phone", "tv", "alerts", "devices"])
            if rnd.random() < 0.05:
                self.now += 300
                self.report(*[self.host(m, "192.168.1.9") for m in (PHONE, PHONE2, LAPTOP, CONSOLE) if rnd.random() < 0.7])
            self.assertIn(self.call("POST", body=body)["statusCode"], (200, 400), body)
        self.assertEqual(200, self.call(query={"data": "1"})["statusCode"])


class Shown(Case):
    def test_who_is_here_and_what_it_is(self):
        self.report(self.host(LAPTOP, "192.168.1.6", wn="GAMING"), self.host(CONSOLE, "192.168.1.20"), self.host(PHONE, "192.168.1.21", dn="Galaxy-S23", j=30))
        v = self.view()
        self.assertTrue(v["online"])
        self.assertEqual(PHONE, v["devices"][0]["mac"])          # joined just now: at the top
        phone, console, router = (self.device(m, v) for m in (PHONE, CONSOLE, ROUTER))
        self.assertEqual(("Galaxy-S23", "phone", 2, self.now - 30, True), (phone["shown"], phone["kind"], phone["sure"], phone["joined"], phone["here"]))
        self.assertEqual(("PlayStation", "console", 2), (console["shown"], console["kind"], console["sure"]))
        self.assertEqual(("router", "router"), (router["role"], router["kind"]))
        self.assertEqual("sensor", self.device(SENSOR, v)["role"])
        self.now += 300
        self.report()
        self.assertEqual((False, self.now - 305), (self.device(PHONE)["here"], self.device(PHONE)["last"]))

    def test_twins_get_the_end_of_their_address(self):
        self.report(self.host(PHONE, "192.168.1.21"), self.host(PHONE2, "192.168.1.22"), self.host(CONSOLE, "192.168.1.20"))
        self.assertEqual(["Phone or tablet (04:05)", "Phone or tablet (04:06)", "PlayStation"],
                         [d["shown"] for d in self.view()["devices"] if not d["role"]])

    def test_offline(self):
        self.report()
        self.now += 15 * 60
        self.assertTrue(self.view()["online"])
        self.now += 2 * 60
        self.assertFalse(self.view()["online"])

    def test_same_alert_is_one_entry_with_a_count(self):
        self.report()
        for _ in range(6):
            self.now += HOUR
            self.send(event="deauth_flood", v=2, mac=ROUTER, target="FF:FF:FF:FF:FF:FF", count=300)
        self.now += 3 * DAY
        self.send(event="deauth_flood", v=2, mac=ROUTER, target="FF:FF:FF:FF:FF:FF", count=300)
        floods = [a for a in self.view()["alerts"] if a["event"] == "deauth_flood"]
        self.assertEqual([1, 6], [a["n"] for a in floods])
        self.assertEqual("aimed at all your devices", floods[0]["line"])
        for part in ("what", "bad", "do", "level", "title"):
            self.assertTrue(floods[0][part], part)

    def test_alerts_of_the_first_program_are_judged_again(self):
        """December: "floods" of 24 messages that were none, and addresses that only asked to join. Whichever cloud program wrote them down."""
        rows = [("unknown_device", "56:00:00:00:00:01", -94, 1)] + [("deauth_flood", ROUTER, -57, 24), ("deauth_flood", NEIGHBOUR, -57, 900)] * 3 \
            + [("unknown_device", "38:7A:0E:00:00:02", -80, 1), ("deauth_flood", ROUTER, -57, 300)]
        for i, (event, mac, rssi, count) in enumerate(rows):
            self.aws.table.put_item(Item={"device": "WIDS_ESP32", "ts": self.now - i * 5000, "event": event, "mac": mac, "rssi": rssi, "channel": "12",
                                          "count": count, "vendor": "Unknown vendor", **({"mail": "sent", "secs": 0} if i % 2 and event == "deauth_flood" else {})})
        for i, event in enumerate(("sensor_back", "blocked_back", "nearby")):      # not shown in the app (any more)
            self.aws.table.put_item(Item={"device": "WIDS_ESP32", "ts": self.now - 100 - i, "event": event, "mac": ROUTER, "gap": 4080, "mail": "sent"})
        self.send(event="heartbeat", mac=ROUTER)
        shown = [(a["event"], a["n"], a["level"], a["line"]) for a in self.view()["alerts"]]
        self.assertEqual([("join_attempt", 1, "fine", "56:00:00:00:00:01 · -94 dBm"), ("join_attempt", 1, "fine", "38:7A:0E:00:00:02 · Intel · -80 dBm"),
                          ("deauth_flood", 1, "act", ROUTER + " · -57 dBm")], shown)

    def test_the_first_sensor_program_is_recognised(self):
        self.send(event="device_list", devices=[LAPTOP, PHONE])
        self.send(event="heartbeat", mac=ROUTER)
        v = self.view()
        self.assertEqual((1, True, []), (v["sensor"]["v"], v["online"], v["devices"]))

    def test_the_card_of_an_alert(self):
        self.report(self.host(LAPTOP, "192.168.1.6"))
        self.now += 2 * DAY
        self.report(self.host(LAPTOP, "192.168.1.6"), self.host(PHONE, "192.168.1.21", dn="Pixel-8"), self.host(CONSOLE, "192.168.1.20"))
        self.send(event="deauth_flood", v=2, mac=ROUTER, target=PHONE, count=300, secs=5, rssi=-74)
        self.now += 5
        self.send(event="evil_twin", v=2, mac=NEIGHBOUR, enc="WPA2", rssi=-60, channel=6)
        self.now += 5
        self.send(event="test_trigger", v=2, mac=ROUTER, rssi=0)
        lines = lambda: sorted((a["event"], a["line"]) for a in self.view()["alerts"])
        flood, twin, test = ("deauth_flood", "aimed at Pixel-8 · -74 dBm"), ("evil_twin", NEIGHBOUR + " · -60 dBm"), ("test_trigger", "you sent it, and it arrived")
        self.assertEqual([flood, twin, test, ("unknown_device", "Pixel-8 · Google Pixel phone"), ("unknown_device", "PlayStation (02:03)")], lines())
        self.now += DAY                                       # gone, and cleared from the list: the old alert still says who it was
        self.report(self.host(LAPTOP, "192.168.1.6"))
        self.change(do="clear", what="devices")
        self.assertEqual([flood, twin, test, ("unknown_device", "Pixel-8"), ("unknown_device", "PlayStation (02:03)")], lines())
        self.assertIn("Pixel-8", "".join(next(a for a in self.view()["alerts"] if a["line"] == "Pixel-8")["what"]))

    def test_the_app_tells_why_uploads_failed(self):
        self.report(event="device_online", up=20, boot="no_cloud", ran=61200, why="memory")
        s = self.view()["sensor"]
        self.assertIn("too small", s["trouble"])
        self.assertIn("too small", s["starts"][0]["why"])
        self.report()
        self.assertEqual("", self.view()["sensor"]["trouble"])

    def test_a_router_restart_does_not_cover_an_attack(self):
        flood = dict(event="deauth_flood", v=2, mac=ROUTER, target="FF:FF:FF:FF:FF:FF", count=180, secs=5, router_rssi=-48)
        self.report()
        self.send(**flood, rssi=-80)
        for _ in range(2):
            self.now += HOUR
            self.send(**flood, rssi=-50)
        own, attack = self.view()["alerts"]
        self.assertEqual(("fine", 2, "most likely your router itself · -50 dBm"), (own["level"], own["n"], own["line"]))
        self.assertEqual(("act", 1, "aimed at all your devices · -80 dBm"), (attack["level"], attack["n"], attack["line"]))
        self.assertEqual(own["title"], attack["title"])
        self.assertIn("no email", own["bad"])

    def test_an_alert_that_was_mailed_does_not_claim_otherwise(self):
        """The one of 27 December came by email. It is explained like the new ones, but without "you got no email"."""
        self.aws.table.put_item(Item={"device": "WIDS_ESP32", "ts": self.now - 100, "saved": self.now - 90, "event": "deauth_flood", "mac": ROUTER,
                                      "target": "FF:FF:FF:FF:FF:FF", "count": 180, "secs": 5, "rssi": -57, "router_rssi": -55, "mail": "sent"})
        alert, = self.view()["alerts"]
        self.assertEqual("fine", alert["level"])
        self.assertNotIn("no email", alert["bad"])

    def test_the_page_knows_every_alert(self):
        """It has an icon for each. The names come from the cloud, so the card, the text behind it and the email cannot differ."""
        page = (ROOT / "webapp" / "index.html").read_text(encoding="utf-8")
        icons = set(re.findall(r"(\w+): '", page.split("const ALERT = {")[1].split("};")[0]))
        self.assertEqual(set(TITLES) - {"sensor_back", "summary"}, icons)
        for name in TITLES.values():
            self.assertNotIn("'" + name + "'", page)

    def test_the_page_has_a_word_for_every_type(self):
        page = (ROOT / "webapp" / "index.html").read_text(encoding="utf-8")
        self.assertEqual(set(KINDS) - {"other"}, set(re.findall(r"(\w+): \[", page.split("const WORD = {")[1].split("};")[0])))

    def test_the_lists_scroll_smoothly_without_a_graphics_card(self):
        """Blur, and layers one can see through, are calculated again for every picture: 14 pictures a second instead of 60."""
        style = (ROOT / "webapp" / "index.html").read_text(encoding="utf-8").split("<style>")[1].split("</style>")[0]
        self.assertNotRegex(style, r"blur\(|backdrop-filter|transition:\s*(all|\.)")
        for scrolls_or_stays in (".sheet-b", ".topbar", "dialog"):
            rule = re.search(r"(?m)^" + re.escape(scrolls_or_stays) + r"\{([^}]*)\}", style).group(1)
            self.assertRegex(rule, r"background:(var\(--bg2\)|#[0-9a-f]{6})")

    def test_when_a_phone_with_two_addresses_was_here(self):
        self.now = self.now // HOUR * HOUR + 600
        self.report(self.host(PHONE, "192.168.1.21"))
        self.now += 3 * HOUR
        self.report(self.host(PHONE2, "192.168.1.22"))
        v = self.change(do="save", mac=PHONE2, same_as=PHONE)
        self.assertEqual([self.now // HOUR, "9"], self.device(PHONE, v)["hours"])

    def test_other_networks_are_not_an_alert(self):
        self.report(near={"mac": NEIGHBOUR, "n": 24})
        self.assertEqual([], self.view()["alerts"])

    def test_nothing_new_is_a_small_answer(self):
        self.report(self.host(PHONE, "192.168.1.21"))
        v = self.view()
        self.aws.table.calls.clear()
        self.assertTrue(self.view(since=v["stamp"])["same"])
        self.assertEqual([("GetItem", "LASTSEEN")], self.aws.table.calls)
        self.now += 5
        self.send(event="test_trigger", v=2, mac=ROUTER)
        self.assertNotIn("same", self.view(since=v["stamp"]))
        self.assertNotIn("same", self.view(since="nonsense"))

    def test_before_the_first_report(self):
        v = self.view()
        self.assertEqual((False, 0, [], []), (v["online"], v["lastSeen"], v["devices"], v["alerts"]))

    def test_how_the_sensor_is_doing(self):
        self.report(event="device_online", boot="frozen", up=9, ran=80000, step="send", crash={"task": "loopTask", "calls": "400d1234"}, heap=120000)
        s = self.view()["sensor"]
        self.assertEqual((120000, 80000, "send", "loopTask"), (s["heap"], s["starts"][0]["ran"], s["starts"][0]["step"], s["starts"][0]["crash"]["task"]))
        self.assertIn("watchdog", s["starts"][0]["why"])



class Changes(Case):
    def setUp(self):
        super().setUp()
        self.report(self.host(LAPTOP, "192.168.1.6"), self.host(PHONE, "192.168.1.21"), self.host(PHONE2, "192.168.1.22"))

    def test_a_name_stays(self):
        v = self.change(do="save", mac=LAPTOP, name="  My\nPC  ", kind="computer")
        self.assertEqual(("MyPC", "computer", 2), tuple(self.device(LAPTOP, v)[k] for k in ("shown", "kind", "sure")))
        for _ in range(3):                                        # used for three more days, under changing IPs
            self.now += DAY
            self.report(self.host(LAPTOP, f"192.168.1.{self.now // DAY % 90 + 100}"))
        for _ in range(200):                                      # then 200 days without it
            self.now += DAY
            self.report()
        self.assertEqual("MyPC", self.device(LAPTOP)["shown"])
        self.assertNotIn("ttl", self.aws.table.one("DEV", int(LAPTOP.replace(":", ""), 16)))
        self.assertIn("ttl", self.aws.table.one("DEV", int(PHONE.replace(":", ""), 16)))

    def test_arabic_and_emoji_names(self):
        self.assertEqual("جوال أبي 📱", self.device(PHONE, self.change(do="save", mac=PHONE, name="جوال أبي 📱"))["shown"])
        self.now += DAY + 60
        self.report(self.host(PHONE, "192.168.1.21"))
        subject, text = next(m for m in self.aws.sns.mails if "These devices" in m[0])
        self.assertIn("جوال أبي 📱", text)

    def test_empty_name_goes_back_to_what_it_is(self):
        self.change(do="save", mac=LAPTOP, name="My PC")
        self.assertEqual("Laptop or PC", self.device(LAPTOP, self.change(do="save", mac=LAPTOP, name="", kind=""))["shown"])

    def test_one_name_per_device(self):
        self.change(do="save", mac=PHONE, name="Dad's phone")
        self.assertIn("already called", self.change(400, do="save", mac=PHONE2, name="dad's PHONE")["error"])
        self.change(do="save", mac=PHONE, name="Dad's phone", kind="phone")     # saving it again is fine

    def test_two_addresses_of_one_phone(self):
        self.change(do="save", mac=PHONE, name="Dad's phone")
        v = self.change(do="save", mac=PHONE2, same_as=PHONE)
        self.assertIsNone(self.device(PHONE2, v))
        self.assertEqual({PHONE, PHONE2}, {a["mac"] for a in self.device(PHONE, v)["addresses"]})
        self.assertIn("already the same", self.change(400, do="save", mac=PHONE, same_as=PHONE2)["error"])
        v = self.change(do="save", mac=PHONE2, same_as="")
        self.assertEqual((1, 1), (len(self.device(PHONE, v)["addresses"]), len(self.device(PHONE2, v)["addresses"])))
        record = lambda mac: self.aws.table.one("DEV", int(mac.replace(":", ""), 16))
        self.assertEqual(([PHONE2], [PHONE], None), (record(PHONE)["apart"], record(PHONE2)["apart"], record(PHONE2).get("linked")))

    def test_it_asks_whether_a_phone_is_back_with_a_new_address(self):
        self.aws.table.items.clear()
        for _ in range(40):                                       # one iPhone lives here for some days, and leaves
            self.now += 2 * HOUR
            self.report(self.host(PHONE, "192.168.1.21", dn="iPhone", do="1,121,3"))
        self.now += 8 * HOUR
        self.report()
        self.now += 300
        self.report(self.host(PHONE2, "192.168.1.22", dn="iPhone", do="1,121,3", j=9))
        v = self.view()
        self.assertEqual((None, {"mac": PHONE, "how": "moved"}), (self.device(PHONE, v)["maybe"], self.device(PHONE2, v)["maybe"]))
        self.assertIn("Perhaps    : iPhone (04:05), back with a new address", v["alerts"][0]["what"][1])
        for name, question in (("Visitor", None), ("", {"mac": PHONE, "how": "moved"})):      # a name of its own is an answer too
            self.assertEqual(question, self.device(PHONE2, self.change(do="save", mac=PHONE2, name=name))["maybe"])
        v = self.change(do="save", mac=PHONE2, same_as=PHONE)
        self.assertEqual((None, None), (self.device(PHONE2, v), self.device(PHONE, v)["maybe"]))
        self.assertIsNone(self.device(PHONE2, self.change(do="save", mac=PHONE2, same_as=""))["maybe"])

    def test_which_address_the_app_joined_by_itself(self):
        self.now += DAY
        self.report(self.host(PHONE, "192.168.1.21", dn="Dads-Galaxy-S23"))
        self.now += 300
        self.report(self.host(PHONE2, "192.168.1.22", dn="Dads-Galaxy-S23", j=9))
        self.assertEqual({PHONE: True, PHONE2: False}, {a["mac"]: a["auto"] for a in self.device(PHONE2)["addresses"]})
        self.assertIsNotNone(self.device(PHONE, self.change(do="save", mac=PHONE, same_as="")))
        self.report(self.host(PHONE2, "192.168.1.22", dn="Dads-Galaxy-S23", j=9))
        self.assertIsNotNone(self.device(PHONE))                  # the app does not join them again
        v = self.change(do="save", mac=PHONE, same_as=PHONE2)
        self.assertEqual({False}, {a["auto"] for a in self.device(PHONE2, v)["addresses"]})        # now the user said it

    def test_the_router_cannot_be_a_phone(self):
        self.assertIn("router", self.change(400, do="save", mac=ROUTER, same_as=PHONE)["error"])
        self.assertIn("router", self.change(400, do="save", mac=PHONE, same_as=SENSOR)["error"])

    def test_two_computers_with_one_name_can_be_told_apart_and_joined(self):
        self.report(self.host(LAPTOP, "192.168.1.6", wn="GAMING"), self.host(CABLE, "192.168.1.17", wn="GAMING"))
        self.assertEqual([("GAMING", "GAMING (02:03)"), ("GAMING", "GAMING (0B:0C)")],
                         sorted((d["own"], d["shown"]) for d in self.view()["devices"] if d["own"]))
        self.assertEqual([{"mac": CABLE, "how": "name"}, {"mac": LAPTOP, "how": "name"}], [self.device(m)["maybe"] for m in (LAPTOP, CABLE)])
        v = self.change(do="save", mac=CABLE, same_as=LAPTOP)         # one computer on cable and WiFi: the user says so
        self.assertEqual(["GAMING"], [d["shown"] for d in v["devices"] if d["own"]])
        self.assertEqual({LAPTOP, CABLE}, {x["mac"] for x in self.device(LAPTOP, v)["addresses"]})
        v = self.change(do="save", mac=CABLE, same_as="")             # it was a mistake, so the app does not ask again
        self.assertEqual([None, None], [self.device(m, v)["maybe"] for m in (LAPTOP, CABLE)])

    def test_forgotten_devices_are_new_again(self):
        self.change(do="save", mac=PHONE2, same_as=PHONE)
        self.now += 2 * DAY
        self.report()
        v = self.change(do="forget", mac=PHONE)
        self.assertEqual((None, None), (self.device(PHONE, v), self.device(PHONE2, v)))
        self.aws.sns.mails.clear()
        self.now += 300
        self.report(self.host(PHONE, "192.168.1.21"))
        self.assertEqual(1, len([m for m in self.aws.sns.mails if "New device" in m[0]]))

    def test_this_access_point_is_mine(self):
        twin = dict(event="evil_twin", v=2, mac=NEIGHBOUR, enc="WPA2", rssi=-60, channel=6)
        self.send(**twin)
        self.assertEqual((False, "look"), tuple(self.view()["alerts"][0][k] for k in ("mine", "level")))
        v = self.change(do="mine", mac=NEIGHBOUR, mine=True)
        self.assertEqual((True, "fine"), tuple(v["alerts"][0][k] for k in ("mine", "level")))
        self.now += 2 * DAY
        self.send(**twin)
        self.assertEqual(1, len([m for m in self.aws.sns.mails if "access point" in m[0]]))
        self.change(do="mine", mac=NEIGHBOUR, mine=False)
        self.send(**twin)
        self.assertEqual(2, len([m for m in self.aws.sns.mails if "access point" in m[0]]))

    def test_it_only_writes_what_the_permissions_allow(self):
        """dashboard-policy.json limits writing to DEV and MUTE."""
        self.aws.table.calls.clear()
        self.change(do="save", mac=PHONE, name="A", kind="phone")
        self.change(do="save", mac=PHONE2, same_as=PHONE)
        self.change(do="mine", mac=NEIGHBOUR, mine=True)
        self.change(do="mine", mac=NEIGHBOUR, mine=False)
        self.change(do="forget", mac=PHONE)
        self.change(do="clear", what="alerts")
        self.change(do="save", mac=LAPTOP, name="B")
        self.change(do="clear", what="devices", keep=False)
        writes = {c for c in self.aws.table.calls if c[0] not in ("GetItem", "Query")}
        self.assertEqual({("UpdateItem", "DEV"), ("DeleteItem", "DEV"), ("PutItem", "MUTE"), ("DeleteItem", "MUTE")}, writes)

    def test_old_permissions_are_explained(self):
        self.aws.table.denied = {"UpdateItem"}
        self.assertIn("dashboard-policy.json", self.change(500, do="save", mac=PHONE, name="A")["error"])


class ClearAll(Case):
    """The two buttons. LAPTOP and PHONE are connected, CONSOLE and PHONE2 were here before."""

    def setUp(self):
        super().setUp()
        self.here = [self.host(LAPTOP, "192.168.1.6", wn="GAMING"), self.host(PHONE, "192.168.1.21", dn="iPad")]
        self.report(*self.here, self.host(CONSOLE, "192.168.1.20"), self.host(PHONE2, "192.168.1.22"))
        for _ in range(5 * 24):                                   # five days
            self.now += HOUR
            self.report(*self.here)
        self.send(event="deauth_flood", v=2, mac=ROUTER, target="FF:FF:FF:FF:FF:FF", count=300)
        self.aws.sns.mails.clear()

    def shown(self, view=None):
        return sorted(d["shown"] for d in (view or self.view())["devices"] if not d["role"])

    def hours(self, n, *hosts):
        """The sensor reports all the time, so it never counts as silent."""
        for _ in range(4 * n):
            self.now += HOUR // 4
            self.report(*hosts)

    def flood(self, **more):
        self.send(event="deauth_flood", v=2, mac=ROUTER, target="FF:FF:FF:FF:FF:FF", count=300, **more)

    def test_alerts(self):
        self.assertEqual(1, len(self.view()["alerts"]))
        self.assertEqual([], self.change(do="clear", what="alerts")["alerts"])
        self.assertEqual(4, len(self.shown()))                    # the other list is untouched
        self.assertEqual(1, len(self.aws.table.of("WIDS_ESP32")))  # hidden, not deleted: this function has no right to delete alerts
        self.now += 60
        self.flood()
        self.assertEqual(1, len(self.view()["alerts"]))

    def test_an_alert_that_arrives_late_is_still_shown(self):
        self.change(do="clear", what="alerts")
        self.now += 60                                            # the sensor had no internet for ten minutes
        self.flood(age=600)
        self.assertEqual([self.now - 600], [a["ts"] for a in self.view()["alerts"]])

    def test_devices_but_not_the_named_ones(self):
        self.change(do="save", mac=CONSOLE, name="Brother")
        v = self.change(do="clear", what="devices", keep=True)
        self.assertEqual(["Brother", "GAMING", "iPad"], self.shown(v))       # PHONE2 is gone; who is connected stays
        self.assertEqual(1, len(v["alerts"]))                     # the other list is untouched
        self.assertEqual({"router", "sensor"}, {d["role"] for d in v["devices"] if d["role"]})

    def test_devices_and_their_names(self):
        for mac, name in ((CONSOLE, "Brother"), (LAPTOP, "My PC")):
            self.change(do="save", mac=mac, name=name, kind="tv")
        self.change(do="save", mac=ROUTER, name="Living room")
        v = self.change(do="clear", what="devices")
        self.assertEqual(["GAMING", "iPad"], self.shown(v))
        self.assertEqual(("", "computer"), (self.device(LAPTOP, v)["name"], self.device(LAPTOP, v)["kind"]))
        self.assertEqual("Living room", self.device(ROUTER, v)["shown"])
        for _ in range(5):                                        # and it can be forgotten again some day
            self.now += HOUR
            self.report(*self.here)
        self.assertIn("ttl", self.aws.table.one("DEV", int(LAPTOP.replace(":", ""), 16)))

    def test_both_addresses_of_a_phone(self):
        self.change(do="save", mac=PHONE2, name="Dad's phone")
        self.change(do="save", mac=PHONE, same_as=PHONE2)         # the old address has the name, the new one is connected
        v = self.change(do="clear", what="devices", keep=True)
        self.assertEqual({PHONE, PHONE2}, {a["mac"] for a in self.device(PHONE2, v)["addresses"]})
        v = self.change(do="clear", what="devices", keep=False)
        self.assertEqual((None, [PHONE]), (self.device(PHONE2, v), [a["mac"] for a in self.device(PHONE, v)["addresses"]]))
        self.now += 300
        self.report(*self.here, self.host(PHONE2, "192.168.1.22"))           # the old address comes back: the link is forgotten too
        v = self.view()
        self.assertEqual([1, 1], [len(self.device(m, v)["addresses"]) for m in (PHONE, PHONE2)])

    def test_a_chosen_type_is_kept_like_a_name(self):
        self.change(do="save", mac=CONSOLE, kind="tv")
        v = self.change(do="clear", what="devices", keep=True)
        self.assertEqual("tv", self.device(CONSOLE, v)["kind"])

    def test_a_new_first_day_without_emails(self):
        self.assertEqual(0, self.view()["learning"])
        v = self.change(do="clear", what="devices")
        self.assertEqual(self.now + DAY, v["learning"])
        self.now += 300
        self.report(*self.here)
        self.assertEqual(self.now + DAY, self.view()["learning"])
        everybody = [*self.here, self.host(CONSOLE, "192.168.1.20"), self.host(PHONE2, "192.168.1.22", dn="Pixel-8")]
        self.hours(23, *everybody)                                # they come home during the day
        self.assertEqual([], self.aws.sns.mails)
        self.hours(48, *everybody)
        self.assertEqual(["[WIDS] These devices are on your WiFi"], [m[0] for m in self.aws.sns.mails])
        self.assertIn("found 4 devices", self.aws.sns.mails[0][1])
        self.assertEqual(0, self.view()["learning"])
        self.now += 60
        self.report(*everybody, self.host(CABLE, "192.168.1.99"))
        self.assertEqual(1, len([m for m in self.aws.sns.mails if "New device" in m[0]]))

    def test_the_sensor_was_off_after_the_button(self):
        self.change(do="clear", what="devices")
        self.now += 3 * DAY
        self.report(*self.here, self.host(CONSOLE, "192.168.1.20"))
        self.assertEqual(["[WIDS] The sensor is back online"], [m[0] for m in self.aws.sns.mails])       # the first day starts now

    def test_an_email_that_is_still_due_is_dropped(self):
        self.aws.sns.broken = True
        self.now += 60
        self.report(*self.here, self.host(CABLE, "192.168.1.99"))
        self.change(do="clear", what="devices")
        self.aws.sns.broken = False
        self.now += 300
        self.report(*self.here, self.host(CABLE, "192.168.1.99"))
        self.assertEqual([], self.aws.sns.mails)

    def test_an_access_point_cannot_undo_it(self):
        """The two notes have the numbers 1 and 2. A fake access point can have such an address, a real one never has."""
        self.change(do="clear", what="alerts")
        for mac in ("00:00:00:00:00:01", "00:00:00:00:00:02"):
            for mine in (True, False):
                self.assertIn("error", self.change(400, do="mine", mac=mac, mine=mine))
        self.assertEqual([], self.view()["alerts"])

    def test_my_access_points_stay_mine(self):
        self.change(do="mine", mac=NEIGHBOUR, mine=True)
        self.change(do="clear", what="alerts")
        self.change(do="clear", what="devices")
        self.now += 60
        self.send(event="evil_twin", v=2, mac=NEIGHBOUR, enc="WPA2", rssi=-60, channel=6)
        self.assertEqual(([], []), (self.aws.sns.mails, self.view()["alerts"]))


if __name__ == "__main__":
    unittest.main()
