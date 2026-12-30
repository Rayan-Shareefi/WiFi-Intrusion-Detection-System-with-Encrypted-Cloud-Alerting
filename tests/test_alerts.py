"""
test_alerts.py — the alert handler: who gets an email about what, and how often?

    python -m unittest discover tests
"""

import base64
import json
import random
import unittest
import urllib.error
from unittest import mock

from fake_aws import Aws

ROUTER, NEIGHBOUR, SENSOR = "60:11:22:33:44:55", "82:AA:BB:CC:DD:EE", "24:0A:C4:01:02:03"
LAPTOP, CONSOLE, PHONE, PHONE2 = "38:7A:0E:01:02:03", "04:F7:78:01:02:03", "2A:01:02:03:04:05", "BE:01:02:03:04:06"
COMPUTER, OTHER, OTHER2 = "54:27:1E:0A:0B:0C", "46:01:02:03:04:07", "4A:01:02:03:04:08"
HOUR, DAY = 3600, 86400
IPHONE, GALAXY = dict(dn="iPhone", do="1,121,3,6,15,108,114,119,252"), dict(dn="Dads-Galaxy-S23", dv="android-dhcp-15", do="1,3,6,15,26,28,51,58,59,43")


class Case(unittest.TestCase):
    def setUp(self):
        self.now = 1_800_000_000
        self.aws = Aws()
        self.start()
        for target, new in (("time.time", lambda: self.now), ("time.sleep", lambda s: None), ("builtins.print", lambda *a, **k: None),
                            ("urllib.request.urlopen", self.registry)):
            p = mock.patch(target, new)
            p.start()
            self.addCleanup(p.stop)

    def start(self, **env):
        self.fn = self.aws.load("wids-alert-handler", DASHBOARD_URL="https://example.test/", **env)

    def registry(self, url, timeout=0):
        self.assertRegex(url, r"^https://api\.macvendors\.com/[0-9A-F-]{8}$")          # never a whole address
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)

    @property
    def mails(self):
        return self.aws.sns.mails

    def post(self, body, token="ingest-secret", raw=False):
        return self.fn.lambda_handler({"requestContext": {}, "headers": {"authorization": "Bearer " + token}, "body": body if raw else json.dumps(body)}, None)

    def ok(self, body):
        self.assertEqual(self.post(body)["statusCode"], 200)

    def host(self, mac, ip, **facts):
        return dict(m=mac, i=ip, s=5, **facts)

    def report(self, *hosts, **more):
        base = dict(device="WIDS_ESP32", event="heartbeat", v=2, mac=ROUTER, aps=[ROUTER], rssi=-48, channel=12, up=100000, boot="power",
                    sweeps=3, gw="192.168.1.1", self={"mac": SENSOR, "ip": "192.168.1.50"},
                    hosts=[self.host(ROUTER, "192.168.1.1"), *hosts])
        self.ok({**base, **more})

    def days_later(self, days, *hosts):
        """The sensor keeps reporting, as it does in real life."""
        end = self.now + int(days * DAY)
        while self.now < end:
            self.now += 900
            self.report(*hosts)

    def device(self, mac):
        return next((d for d in self.aws.table.of("DEV") if d.get("mac") == mac), None)


class OldSensor(Case):
    """The new cloud code together with the sensor program that is on the board today."""

    def old(self, event, mac, **more):
        self.ok({**dict(device="WIDS_ESP32", event=event, mac=mac, rssi=-57, channel=12, count=24, known_devices=11, missed=0, ts=self.now), **more})

    def test_december_flood_mails_are_gone(self):
        """24 messages, most of them repeats, are no attack: not from our own router and not from another network."""
        self.old("heartbeat", ROUTER)
        for mac, count in ((ROUTER, 24), (NEIGHBOUR, 24), (ROUTER, 99), (NEIGHBOUR, 5000)) * 3:
            self.now += 600
            self.old("deauth_flood", mac, count=count)
        self.assertEqual(([], []), (self.mails, self.aws.table.of("WIDS_ESP32")))

    def test_flood_on_our_router_is_mailed_once_a_day(self):
        self.old("heartbeat", ROUTER)
        for _ in range(6):
            self.now += 60
            self.old("deauth_flood", ROUTER, count=300)
        self.assertEqual(1, len(self.mails))
        self.assertIn("WHAT TO DO", self.mails[0][1])
        self.now += DAY
        self.old("deauth_flood", ROUTER, count=300)
        self.assertEqual(2, len(self.mails))

    def test_seven_join_requests_are_one_mail(self):
        self.old("heartbeat", ROUTER)
        for i in range(7):
            self.now += 600
            self.old("unknown_device", f"2A:00:00:00:00:0{i}")
        self.assertEqual(1, len(self.mails))
        self.assertIn("asked to join", self.mails[0][0])

    def test_the_old_list_is_kept(self):
        self.ok(dict(event="device_list", count=2, devices=[LAPTOP, "nonsense", PHONE]))
        self.assertEqual([LAPTOP, PHONE], self.aws.table.one("DEVICELIST")["devices"])
        self.assertEqual(1, self.aws.cw.count)


class NewDevices(Case):
    def test_first_day_is_quiet_then_one_summary(self):
        hosts = [self.host(LAPTOP, "192.168.1.17", wn="DAD-LAPTOP"), self.host(CONSOLE, "192.168.1.20"), self.host(PHONE, "192.168.1.21", dn="Galaxy-S23")]
        self.report(*hosts)
        self.days_later(0.9, *hosts)
        self.assertEqual([], self.mails)
        self.days_later(3, *hosts)
        self.assertEqual(1, len(self.mails))
        subject, text = self.mails[0]
        for part in ("DAD-LAPTOP", "PlayStation", "Galaxy-S23", "Samsung phone"):
            self.assertIn(part, text)
        self.assertNotIn("Your router", text)
        self.assertNotIn(ROUTER, text)

    def settled(self, *hosts):
        self.report(*hosts)
        self.days_later(1.1, *hosts)
        self.mails.clear()

    def test_one_mail_per_new_device(self):
        laptop = self.host(LAPTOP, "192.168.1.17")
        self.settled(laptop)
        visitor = self.host(PHONE, "192.168.1.30", dn="Pixel-8", dv="android-dhcp-15", j=4)
        self.now += 60
        self.report(laptop, visitor)
        self.assertEqual(1, len(self.mails))
        subject, text = self.mails[0]
        self.assertEqual("[WIDS] New device joined: Pixel-8", subject)
        for part in ("WHAT HAPPENED", "IS IT BAD?", "WHAT TO DO", "Google Pixel phone", 'it told the router its name is "Pixel-8"', PHONE, "192.168.1.30", "https://example.test/"):
            self.assertIn(part, text)
        self.days_later(2, laptop, visitor)
        self.days_later(2, laptop)
        self.days_later(1, laptop, visitor)                       # comes back: not new
        self.assertEqual(1, len(self.mails))
        self.assertEqual(["unknown_device"], [a["event"] for a in self.aws.table.of("WIDS_ESP32")])

    def test_three_at_once_are_one_mail(self):
        self.settled()
        self.now += 60
        self.report(*[self.host(f"2A:00:00:00:00:0{i}", f"192.168.1.3{i}") for i in range(3)])
        self.assertEqual(1, len(self.mails))
        self.assertEqual("[WIDS] 3 new devices joined", self.mails[0][0])

    def test_a_phone_with_a_new_address_is_the_same_phone(self):
        old = self.host(PHONE, "192.168.1.21", dn="Dads-Galaxy-S23")
        self.settled(old)
        self.aws.table.one("DEV", int(PHONE.replace(":", ""), 16))["name"] = "Dad's phone"
        self.days_later(0.2)                                      # he left the house
        self.now += 60
        self.report(self.host(PHONE2, "192.168.1.22", dn="Dads-Galaxy-S23"))
        self.assertEqual([], self.mails)
        self.assertEqual((PHONE, "auto"), (self.device(PHONE2)["same_as"], self.device(PHONE2)["linked"]))

    def test_two_phones_with_the_same_name_at_once_are_two_phones(self):
        old = self.host(PHONE, "192.168.1.21", dn="Dads-Galaxy-S23")
        self.settled(old)
        self.now += 60
        self.report(old, self.host(PHONE2, "192.168.1.22", dn="Dads-Galaxy-S23"))
        self.assertEqual(1, len(self.mails))
        self.assertNotIn("same_as", self.device(PHONE2))

    def test_two_computers_with_one_name_are_two(self):
        pc, laptop = self.host(LAPTOP, "192.168.1.6", wn="GAMING"), self.host(COMPUTER, "192.168.1.17", wn="GAMING")
        self.report(pc, laptop)
        self.days_later(1.1, pc, laptop)
        self.assertIn("found 2 devices:", self.mails[0][1])
        for part in ("GAMING (02:03): Windows", "GAMING (0B:0C): Windows"):
            self.assertIn(part, self.mails[0][1])
        self.assertEqual({None}, {self.device(m).get("same_as") for m in (LAPTOP, COMPUTER)})

    def test_a_strange_computer_cannot_hide_behind_a_known_name(self):
        pc, strange = self.host(LAPTOP, "192.168.1.6", wn="GAMING"), self.host(COMPUTER, "192.168.1.17", wn="GAMING")
        for known_is_on in (True, False):
            with self.subTest(known_is_on=known_is_on):
                self.aws.table.items.clear()
                self.mails.clear()
                self.settled(pc)
                self.aws.table.one("DEV", int(LAPTOP.replace(":", ""), 16))["name"] = "My PC"
                self.days_later(0.2, *[pc] * known_is_on)
                self.now += 60
                self.report(strange, *[pc] * known_is_on)
                self.assertEqual(["[WIDS] New device joined: GAMING"], [m[0] for m in self.mails])
                self.assertIn('"GAMING" is also the name of another device on your list, "My PC"', self.mails[0][1])
                self.assertNotIn("same_as", self.device(COMPUTER))

    def test_a_name_that_comes_later_still_links(self):
        self.report(self.host(PHONE, "192.168.1.21", dn="Dads-Galaxy-S23"))
        self.report(self.host(PHONE2, "192.168.1.22"))
        self.assertNotIn("same_as", self.device(PHONE2))
        self.report(self.host(PHONE2, "192.168.1.22", dn="Dads-Galaxy-S23"))
        self.assertEqual(PHONE2, self.device(PHONE)["same_as"])   # without a name from the user, the address in use is the entry

    def test_a_device_is_never_linked_to_itself_or_to_the_router(self):
        number = lambda mac: int(mac.replace(":", ""), 16)
        self.report(self.host(PHONE, "192.168.1.21"), hosts=[self.host(NEIGHBOUR, "192.168.1.1", dn="Dads-Galaxy-S23")])
        self.report(self.host(PHONE, "192.168.1.21", dn="Dads-Galaxy-S23"))
        self.assertEqual("router", self.device(NEIGHBOUR)["role"])
        self.assertNotIn("same_as", self.device(PHONE))           # an old router with the same name is not this phone
        self.aws.table.items.clear()
        self.report(self.host(PHONE, "192.168.1.21"))
        self.report(self.host(PHONE2, "192.168.1.22", dn="Dads-Galaxy-S23"))
        self.aws.table.one("DEV", number(PHONE2)).update(same_as=PHONE, linked="user")
        self.report(self.host(PHONE, "192.168.1.21", dn="Dads-Galaxy-S23"))
        self.assertNotIn("same_as", self.device(PHONE))           # its only namesake is its own second address

    def test_a_link_the_user_undid_stays_undone(self):
        self.report(self.host(PHONE, "192.168.1.21", dn="Dads-Galaxy-S23"))
        self.report(self.host(PHONE2, "192.168.1.22"))
        self.aws.table.one("DEV", int(PHONE2.replace(":", ""), 16))["linked"] = "no"
        self.report(self.host(PHONE2, "192.168.1.22", dn="Dads-Galaxy-S23"))
        self.assertNotIn("same_as", self.device(PHONE2))

    def test_common_names_do_not_link(self):
        self.settled(self.host(PHONE, "192.168.1.21", dn="iPhone"))
        self.days_later(0.2)
        self.now += 60
        self.report(self.host(PHONE2, "192.168.1.22", dn="iPhone"))
        self.assertEqual(1, len(self.mails))
        self.assertIn("Same device as", self.mails[0][1])         # and the mail explains changing addresses

    def test_devices_of_the_old_list_are_not_new(self):
        self.ok(dict(event="device_list", count=1, devices=[PHONE]))
        self.settled()
        self.now += 60
        self.report(self.host(PHONE, "192.168.1.21"))
        self.assertEqual([], self.mails)
        self.assertIsNotNone(self.device(PHONE))

    def test_the_users_fields_are_never_overwritten(self):
        laptop = self.host(LAPTOP, "192.168.1.17", wn="X")
        self.report(laptop)
        d = self.aws.table.one("DEV", int(LAPTOP.replace(":", ""), 16))
        d.update(name="My PC", kind="computer")
        self.days_later(1, dict(laptop, i="192.168.1.99", wn="Y"))
        d = self.device(LAPTOP)
        self.assertEqual(("My PC", "computer", "192.168.1.99", "Y"), (d["name"], d["kind"], d["ip"], d["wn"]))

    def test_everybody_may_connect(self):
        """Nothing is ever blocked. A mark from the version that had a Block button means nothing any more."""
        phone = self.host(PHONE, "192.168.1.21", dn="Dads-Galaxy-S23")
        self.settled(phone)
        self.aws.table.one("DEV", int(PHONE.replace(":", ""), 16))["blocked"] = 1
        self.days_later(2, phone)
        self.assertEqual([], self.mails)

    def test_at_which_hours_it_was_here(self):
        phone = self.host(PHONE, "192.168.1.21")
        self.now = self.now // DAY * DAY - 300
        for hour in range(48):                                    # two days: the phone is only at home from 18:00 to 08:00
            self.days_later(1 / 24, *[phone] * (hour % 24 >= 18 or hour % 24 < 8))
        history = self.device(PHONE)["hours"]
        hours = {(int(history["h"]) - k) % 24 for k in range(168) if int(history["bits"], 16) >> k & 1}
        self.assertEqual({*range(18, 24), *range(0, 9)} - {8}, hours - {8})        # it left around 8 o'clock
        self.assertNotIn(12, hours)
        history = self.device(SENSOR)["hours"]                    # its own hours tell when nobody was watching
        self.assertEqual(48, bin(int(history["bits"], 16)).count("1"))

    def test_the_last_hour_before_it_left_counts_too(self):
        """A record is written every half hour at most, so the end of a visit has to be added when the device leaves."""
        self.now = 1_800_000_000 // HOUR * HOUR + 50 * 60          # ten minutes before the full hour
        phone = self.host(PHONE, "192.168.1.21")
        self.report(phone)
        self.now += 15 * 60                                       # five past: still here, but nothing to write yet
        self.report(phone)
        last = self.now - 5
        self.now += 20 * 60
        self.report()
        history = self.device(PHONE)["hours"]
        self.assertEqual((last // HOUR, "3"), (history["h"], history["bits"]))

    def test_restart_does_not_empty_the_list(self):
        laptop = self.host(LAPTOP, "192.168.1.17")
        self.report(laptop)
        self.now += 60
        self.report(event="device_online", sweeps=0, hosts=[], up=5)
        self.assertIn(LAPTOP, [h["mac"] for h in self.aws.table.one("PRESENCE")["hosts"]])
        self.now += 60
        self.report(up=60)                                        # a complete look: now it is really gone
        self.assertNotIn(LAPTOP, [h["mac"] for h in self.aws.table.one("PRESENCE")["hosts"]])

    def test_last_seen_of_a_device_that_left(self):
        laptop = self.host(LAPTOP, "192.168.1.17")
        self.report(laptop)
        self.now += 300
        self.report(laptop)
        here = self.now
        self.now += 300
        self.report()
        self.assertEqual(here - 5, self.device(LAPTOP)["last"])

    def test_makers_are_asked_once(self):
        asked = []

        def registry(url, timeout=0):
            asked.append(url)
            return mock.MagicMock(__enter__=lambda s: mock.Mock(read=lambda n: b"ACME Lamps Co., Ltd."))
        with mock.patch("urllib.request.urlopen", registry):
            host = self.host("70:01:02:03:04:05", "192.168.1.40")
            self.report(host)
            self.days_later(1, host)
        self.assertEqual(["https://api.macvendors.com/60-11-22", "https://api.macvendors.com/70-01-02"], sorted(asked))
        self.assertEqual("ACME Lamps", self.device("70:01:02:03:04:05")["maker"])


    def test_no_answer_about_a_maker_is_asked_once_a_day(self):
        asked, slept = [], []

        def registry(url, timeout=0):
            asked.append(url)
            raise TimeoutError("no answer")
        hosts = [self.host(f"70:01:0{i}:03:04:05", f"192.168.1.4{i}") for i in range(3)]
        with mock.patch("urllib.request.urlopen", registry), mock.patch("time.sleep", slept.append):
            for _ in range(40):                                   # ten hours
                self.now += 900
                self.report(*hosts)
            self.assertEqual((4, 2), (len(asked), len(slept)))    # three devices and the router, two per report
            self.start(MAKER_LOOKUP="off")
            self.now += 2 * DAY
            self.report(*hosts)
            self.assertEqual((4, 2), (len(asked), len(slept)))


class NewAddresses(Case):
    """A phone makes up a new address for every WiFi name, and some change it every few weeks. It stays one entry."""

    WORK = {*range(17, 24), *range(0, 8)}                         # the hours at home of somebody who works from 8 to 17
    ALWAYS = set(range(24))

    def setUp(self):
        super().setUp()
        self.now = 1_800_000_000 // DAY * DAY
        self.on, self.heard = set(), {}                           # who is connected, and what the sensor knows about every address

    def tell(self):
        """A report of the sensor: everybody who answered during the last 15 minutes."""
        for mac in self.on:
            self.heard[mac]["last"] = self.now - 5
        self.report(*[dict(m=mac, i=f"192.168.1.{n}", s=self.now - k["last"], j=self.now - k["joined"], **k["facts"])
                      for n, (mac, k) in enumerate(self.heard.items(), 20) if self.now - k["last"] <= 900])

    def join(self, mac, facts, after=20):
        self.now += after
        self.on.add(mac)
        self.heard[mac] = dict(facts=facts, joined=self.now, last=self.now)
        self.now += 9                                             # that long the sensor waits before it reports somebody new
        self.tell()

    def wait(self, minutes):
        for _ in range(minutes // 5):
            self.now += 300
            self.tell()

    def live(self, days, *phones):
        """phones: (address, facts, hours at home)"""
        for _ in range(round(days * 96)):
            self.now += 900
            home = {mac: facts for mac, facts, hours in phones if self.now // HOUR % 24 in hours}
            self.on &= home.keys()
            for mac in [m for m in home if m not in self.on]:
                self.join(mac, home[mac], 0)
            self.tell()

    def record(self, mac):
        return self.aws.table.one("DEV", int(mac.replace(":", ""), 16))

    def entries(self):
        devices = {d["mac"]: d for d in self.aws.table.of("DEV") if not d.get("role")}
        return sorted({self.fn.find_root(m, devices) for m in devices})

    def test_it_switches_to_the_other_wifi_name_at_home(self):
        """The old address stays on the sensor's list for 15 minutes. That made two entries of one phone."""
        for facts in (GALAXY, IPHONE):
            with self.subTest(facts["dn"]):
                self.aws.table.items.clear()
                self.on.clear()
                self.live(1.5, (PHONE, facts, self.ALWAYS))
                self.mails.clear()
                self.on.clear()
                self.join(PHONE2, facts)
                self.wait(30)
                self.assertEqual(([PHONE2], "auto", []), (self.entries(), self.device(PHONE)["linked"], self.mails))
                for mac in (PHONE, PHONE2) * 6:                   # and back and forth, sometimes before the old address is off the list
                    self.on.clear()
                    self.join(mac, facts)
                    self.wait(5)
                self.assertEqual(([PHONE2], []), (self.entries(), self.mails))
                self.assertNotIn("apart", {*self.device(PHONE), *self.device(PHONE2)})

    def test_it_comes_home_with_a_new_address(self):
        """Nobody saw the change, so it looks like a visitor: one email that says who it may be, and later one entry again."""
        self.live(5, (PHONE, IPHONE, self.WORK))
        self.record(PHONE)["name"] = "Dad's phone"
        self.mails.clear()
        self.live(1, (PHONE2, IPHONE, self.WORK - set(range(0, 8))))
        self.assertEqual(["[WIDS] New device joined: iPhone (04:06)"], [m[0] for m in self.mails])
        for part in ("Perhaps    : Dad's phone, back with a new address", "Same device as", "joins them by itself after a few days"):
            self.assertIn(part, self.mails[0][1])
        self.assertEqual("Dad's phone", self.aws.table.of("WIDS_ESP32")[-1]["maybe"])
        self.live(1.5, (PHONE2, IPHONE, self.WORK))
        self.assertEqual([PHONE, PHONE2], self.entries())         # too early to be sure
        self.live(2, (PHONE2, IPHONE, self.WORK))
        self.assertEqual(([PHONE], "later", 1), (self.entries(), self.device(PHONE2)["linked"], len(self.mails)))

    def test_it_comes_back_from_a_trip_with_a_new_address(self):
        """That proves less, so it takes a week."""
        self.live(5, (PHONE, IPHONE, self.WORK))
        self.live(4)
        self.live(6, (PHONE2, IPHONE, self.WORK))
        self.assertEqual([PHONE, PHONE2], self.entries())
        self.live(2, (PHONE2, IPHONE, self.WORK))
        self.assertEqual([PHONE2], self.entries())

    def test_a_name_of_its_own_is_enough(self):
        self.live(5, (PHONE, GALAXY, self.WORK))
        self.mails.clear()
        self.live(1, (PHONE2, GALAXY, self.WORK))
        self.assertEqual(([PHONE2], []), (self.entries(), self.mails))

    def test_two_iphones_of_a_family_stay_two(self):
        self.live(8, (PHONE, IPHONE, self.WORK), (PHONE2, IPHONE, set(range(12, 24))))
        self.assertEqual([PHONE, PHONE2], self.entries())
        self.assertEqual(([PHONE2], [PHONE]), (self.device(PHONE)["apart"], self.device(PHONE2)["apart"]))

    def test_a_name_is_never_guessed(self):
        """Two iPhones change their address on the same day. Which one is Dad's? Without names it does not matter, and two stay two."""
        for name, before, entries in ((None, (PHONE, OTHER), [OTHER2, PHONE2]), ("Dad's phone", (PHONE, OTHER), [PHONE, OTHER, OTHER2, PHONE2]),
                                      ("Dad's phone", (PHONE,), [PHONE, OTHER2, PHONE2])):
            with self.subTest(name, before=before):
                self.aws.table.items.clear()
                self.live(5, *[(m, IPHONE, self.WORK) for m in before])
                if name:
                    self.record(PHONE)["name"] = name
                self.live(9, (PHONE2, IPHONE, self.WORK), (OTHER2, IPHONE, self.WORK))
                self.assertEqual(sorted(entries), self.entries())

    def test_a_visitor_is_never_taken_for_a_family_phone_that_is_out(self):
        self.live(5, (PHONE, IPHONE, self.WORK))
        self.mails.clear()
        self.live(1, (PHONE, IPHONE, self.WORK), (PHONE2, IPHONE, {11, 12, 13}))
        self.assertEqual(1, len(self.mails))
        self.live(9, (PHONE, IPHONE, self.WORK))
        self.assertEqual(([PHONE, PHONE2], 1), (self.entries(), len(self.mails)))

    def test_two_left_and_one_came(self):
        self.live(3, (PHONE, IPHONE, self.ALWAYS), (OTHER, IPHONE, self.ALWAYS))
        self.mails.clear()
        self.on.clear()
        self.join(PHONE2, IPHONE)
        self.wait(30)
        self.assertEqual((sorted([PHONE, OTHER, PHONE2]), 1), (self.entries(), len(self.mails)))

    def test_one_phone_is_only_one_of_the_old_ones(self):
        """A visitor had left on the same day. That entry stays the visitor's."""
        self.live(4, (PHONE, IPHONE, self.WORK))
        self.live(0.5, (PHONE, IPHONE, self.WORK), (OTHER, IPHONE, {1, 2}))
        self.live(8.5, (PHONE2, IPHONE, self.WORK))
        self.assertEqual(sorted([OTHER, PHONE2]), self.entries())

    def test_visitors_who_left_again(self):
        """They do not stand in the way of a phone that fits, and are not taken for one that is on a trip."""
        self.live(5, (PHONE, IPHONE, self.WORK))
        self.record(PHONE)["name"] = "Dad's phone"
        self.live(1, (PHONE2, IPHONE, self.WORK), (OTHER, IPHONE, {19, 20}))
        self.live(6, (PHONE2, IPHONE, self.WORK))
        self.assertEqual(sorted([PHONE, OTHER]), self.entries())
        self.aws.table.items.clear()
        self.live(5, (PHONE, IPHONE, self.ALWAYS))
        self.live(20 / 24)
        self.live(37 / 24, (PHONE2, IPHONE, self.ALWAYS))         # a guest for two nights
        self.live(5)
        self.assertEqual([PHONE, PHONE2], self.entries())

    def test_a_visitor_who_was_taken_for_a_family_phone(self):
        """He came seconds after it had left. As soon as both are here, they are two, and the email follows."""
        self.live(3, (PHONE, IPHONE, self.ALWAYS))
        self.mails.clear()
        self.on.clear()
        self.join(PHONE2, IPHONE)
        self.wait(40)
        self.assertEqual(([PHONE2], []), (self.entries(), self.mails))
        self.join(PHONE, IPHONE)
        self.wait(20)
        self.assertEqual(([PHONE, PHONE2], 1), (self.entries(), len(self.mails)))
        self.assertEqual("[WIDS] New device joined: iPhone (04:06)", self.mails[0][0])
        self.assertIn("At first it was taken for iPhone (04:05)", self.mails[0][1])
        self.on.discard(PHONE)
        self.wait(600)
        self.assertEqual(([PHONE, PHONE2], 1), (self.entries(), len(self.mails)))

    def test_only_the_wrong_link_is_cut(self):
        """The family's phone has two addresses. The visitor was joined to the second one, and then it comes back with the first one."""
        self.live(1.5, (PHONE, IPHONE, self.ALWAYS))
        for mac in (OTHER, PHONE2, PHONE):
            self.on.clear() if mac != PHONE else None
            self.join(mac, IPHONE)
            self.wait(40)
        self.assertEqual((sorted([OTHER, PHONE2]), OTHER), (self.entries(), self.device(PHONE)["same_as"]))

    def test_no_email_on_the_first_day(self):
        self.live(0.3, (PHONE, IPHONE, self.ALWAYS))
        self.on.clear()
        for mac in (PHONE2, PHONE):
            self.join(mac, IPHONE)
            self.wait(40)
        self.assertEqual(([PHONE, PHONE2], []), (self.entries(), self.mails))

    def test_a_stranger_who_changes_the_address_at_once(self):
        """The sensor was offline for some minutes, and its first report already has both addresses. One device, one email."""
        self.live(1.5, (LAPTOP, {}, self.ALWAYS))
        self.mails.clear()
        self.now += 600
        self.heard[PHONE], self.heard[PHONE2] = dict(facts=GALAXY, joined=self.now - 540, last=self.now - 360), dict(facts=GALAXY, joined=self.now - 350, last=self.now)
        self.on.add(PHONE2)
        self.wait(30)
        self.assertEqual(([LAPTOP, PHONE2], ["[WIDS] New device joined: Dads-Galaxy-S23"]), (self.entries(), [m[0] for m in self.mails]))

    def test_a_name_belongs_to_the_phone_that_is_in_use(self):
        """Mom's new iPhone was taken for a visitor's. She gets her name, and then the visitor comes again."""
        self.live(2, (PHONE, IPHONE, {15, 16, 17}))
        self.live(5, (PHONE2, IPHONE, self.WORK))
        self.assertEqual([PHONE2], self.entries())
        self.record(PHONE2)["name"] = "Mom's phone"               # the app writes it to the entry
        self.mails.clear()
        self.live(1, (PHONE2, IPHONE, self.WORK), (PHONE, IPHONE, {18, 19, 20}))
        self.assertEqual(([PHONE, PHONE2], None, []), (self.entries(), self.device(PHONE).get("name"), self.mails))

    def test_one_phone_is_never_marked_as_two(self):
        """The sensor missed that it joined, somebody else arrives, and the router still answers for the old address for a while."""
        self.live(1.5, (PHONE, IPHONE, self.ALWAYS))
        self.on.clear()
        self.join(PHONE2, IPHONE)
        self.wait(30)
        for missed, router_answers in ((True, False), (False, True)):
            for old, new in ((PHONE2, PHONE), (PHONE, PHONE2)):
                joined = self.heard[new]["joined"]
                self.on = {old} if router_answers else set()
                self.join(new, IPHONE)
                if missed:
                    self.heard[new]["joined"] = joined
                for n in range(6):                                # reports come quickly, because others arrive
                    self.now += 60
                    self.tell()
                self.on = {new}
                self.wait(30)
        self.on.clear()                                           # ten minutes later it changes back, right after it answered once more
        self.join(PHONE, IPHONE)
        self.wait(10)
        self.heard[PHONE]["last"], self.on = self.now + 10, {PHONE2}
        self.now += 30
        self.tell()
        self.assertEqual(1, len(self.entries()))
        self.assertNotIn("apart", {*self.device(PHONE), *self.device(PHONE2)})

    def test_the_email_waits_only_while_it_is_unclear(self):
        self.live(3, (PHONE, IPHONE, self.ALWAYS))
        self.mails.clear()
        self.on.clear()                                           # silent for two minutes: asleep, or gone?
        self.join(PHONE2, IPHONE, after=100)
        self.assertEqual([], self.mails)
        self.on.add(PHONE)                                        # it was asleep
        self.wait(5)
        self.assertEqual(1, len(self.mails))
        self.wait(60)
        self.assertEqual(([PHONE, PHONE2], 1), (self.entries(), len(self.mails)))

    def test_what_the_user_said_stays(self):
        self.live(3, (PHONE, IPHONE, self.ALWAYS), (PHONE2, IPHONE, self.ALWAYS))
        self.record(PHONE2).update(same_as=PHONE, linked="user")
        self.live(1, (PHONE, IPHONE, self.ALWAYS), (PHONE2, IPHONE, self.ALWAYS))
        self.assertEqual([PHONE], self.entries())                 # "it is one device", although both are connected
        self.aws.table.items.clear()
        self.live(5, (PHONE, IPHONE, self.WORK))
        self.live(1, (PHONE2, IPHONE, self.WORK))
        self.record(PHONE2)["linked"] = "no"
        self.live(9, (PHONE2, IPHONE, self.WORK))
        self.assertEqual([PHONE, PHONE2], self.entries())         # "it is not the same"
        self.aws.table.items.clear()
        self.live(1.5, (PHONE, GALAXY, self.ALWAYS))
        self.on.clear()
        self.join(PHONE2, GALAXY)
        self.record(PHONE)["name"], self.record(PHONE2)["name"] = "Dad's phone", "Dad's phone, 5 GHz"
        self.wait(30)
        self.assertEqual([PHONE, PHONE2], self.entries())         # both have a name of their own

    def test_the_entry_does_not_expire_while_the_phone_is_used(self):
        """It uses its other address for months, but that one hangs on the entry."""
        self.live(1.5, (PHONE, IPHONE, self.ALWAYS))
        for mac in (PHONE2, PHONE):
            self.on.clear()
            self.join(mac, IPHONE)
            self.wait(30)
        self.assertEqual([PHONE2], self.entries())
        self.record(PHONE2)["ttl"] = self.now + 5 * DAY
        self.wait(60)
        self.assertGreater(self.device(PHONE2)["ttl"], self.now + 40 * DAY)

    def test_what_is_forgotten_when(self):
        self.live(0.2, (PHONE, IPHONE, self.ALWAYS), (PHONE2, GALAXY, self.ALWAYS), (LAPTOP, {}, self.ALWAYS))
        days = lambda mac: round((self.device(mac)["ttl"] - self.now) / DAY)
        self.assertEqual((45, 180, 180), (days(PHONE), days(PHONE2), days(LAPTOP)))


class Sensor(Case):
    def test_back_after_a_power_cut(self):
        self.report()
        self.now += 3 * HOUR
        self.report(event="device_online", boot="power", up=8, ran=0, step="")
        self.assertEqual(["[WIDS] The sensor is back online"], [m[0] for m in self.mails])
        for part in ("silent for 3 hours", "had no power", "USB port"):
            self.assertIn(part, self.mails[0][1])
        self.assertEqual([], self.aws.table.of("WIDS_ESP32"))     # only an email, not an entry in the app

    def test_the_reason_of_failed_uploads_is_kept(self):
        self.report()
        self.now += 960
        self.report(event="device_online", up=20, boot="no_cloud", ran=61200, why="encryption -32512")
        self.assertEqual([], self.mails)                          # 16 minutes: no email
        state = self.aws.table.of("LASTSEEN")[0]
        self.assertEqual("encryption -32512", state["starts"][0]["why"])
        self.now += 300
        self.report(why="memory")                                 # later trouble does not change the story of the restart
        state = self.aws.table.of("LASTSEEN")[0]
        self.assertEqual(("memory", "encryption -32512"), (state["why"], state["starts"][0]["why"]))
        self.now += 2700
        self.report(event="device_online", up=20, boot="no_cloud", ran=61200, why="address")
        self.assertIn("name lookup", self.mails[-1][1])

    def test_back_after_an_internet_outage(self):
        self.report(up=50000)
        self.now += 2 * HOUR
        self.report(up=50000 + 2 * HOUR, rejoins=1)
        self.assertIn("the board itself kept running", self.mails[0][1])

    def test_back_after_a_hang(self):
        self.report()
        self.now += HOUR
        self.report(event="device_online", boot="frozen", up=8, ran=80000, step="send", crash={"task": "loopTask", "calls": "400d1234 400d5678", "cause": 1})
        self.assertIn('It was busy with "send"', self.mails[0][1])
        self.assertIn("22 hours", self.mails[0][1])
        start = self.aws.table.one("LASTSEEN")["starts"][0]
        self.assertEqual(("frozen", "loopTask"), (start["boot"], start["crash"]["task"]))

    def test_short_gaps_are_not_mailed(self):
        self.report()
        for _ in range(20):
            self.now += 29 * 60
            self.report()
        self.assertEqual([], self.mails)

    def test_the_old_program_only_reports_every_half_hour(self):
        for _ in range(20):
            self.now += 31 * 60
            self.ok(dict(device="WIDS_ESP32", event="heartbeat", mac=ROUTER, ts=self.now))
        self.assertEqual([], self.mails)
        self.now += 3 * HOUR
        self.ok(dict(device="WIDS_ESP32", event="device_online", mac=ROUTER, ts=self.now))
        self.assertEqual(["[WIDS] The sensor is back online"], [m[0] for m in self.mails])

    def test_every_report_counts_for_the_alarm(self):
        self.aws.table.denied = {"GetItem", "Query", "UpdateItem", "PutItem"}
        self.report()
        self.assertEqual(1, self.aws.cw.count)


class Attacks(Case):
    def attack(self, **more):
        self.ok({**dict(device="WIDS_ESP32", event="deauth_flood", v=2, mac=ROUTER, target="FF:FF:FF:FF:FF:FF", count=640, secs=5, rssi=-75,
                        router_rssi=-48, channel=12, age=20), **more})

    def test_the_mail_explains_itself(self):
        self.report()
        self.attack()
        subject, text = self.mails[0]
        self.assertEqual("[WIDS] Deauthentication flood detected", subject)
        for part in ("640", "within 5 seconds", "Normal is 0 to 5", "all your devices", "much weaker", "another machine", "IS IT BAD?", "1. ", "WPA3"):
            self.assertIn(part, text)
        saved = [a for a in self.aws.table.of("WIDS_ESP32")][0]
        self.assertEqual((self.now - 20, "sent"), (saved["ts"], saved["mail"]))

    def test_it_names_the_device_under_attack(self):
        self.report(self.host(PHONE, "192.168.1.21", dn="Dads-Galaxy-S23"))
        self.attack(target=PHONE)
        self.assertIn("one device: Dads-Galaxy-S23", self.mails[0][1])

    def test_the_routers_own_messages_are_not_mailed(self):
        """27 December, 23:52: 180 messages, as strong as the router itself. That is no reason for an email, but the app lists it."""
        self.report()
        self.attack(count=180, rssi=-51)
        self.assertEqual([], self.mails)
        self.assertEqual([(180, "none")], [(a["count"], a["mail"]) for a in self.aws.table.of("WIDS_ESP32")])

    def test_a_restart_that_threw_the_sensor_out_too(self):
        """It did not know the router's signal at that moment, so the one in its last report counts."""
        self.report(rssi=-60)
        self.attack(rssi=-58, router_rssi=0, age=150)
        self.assertEqual([], self.mails)
        self.now += 60
        self.attack(rssi=-85, router_rssi=0)
        self.assertEqual(1, len(self.mails))
        self.assertIn("much weaker than your router's own signal (-85 against -60 dBm)", self.mails[0][1])

    def test_how_strong_is_as_strong(self):
        for apart in (0, 11, -11, 12, -12):
            self.now += 2 * DAY
            before = len(self.mails)
            self.attack(rssi=-60 + apart, router_rssi=-60)
            self.assertEqual(abs(apart) >= 12, len(self.mails) > before, apart)

    def test_nothing_to_compare_with_is_mailed(self):
        for unknown in ({"router_rssi": 0}, {"rssi": 0}):         # and no report yet
            self.now += 2 * DAY
            before = len(self.mails)
            self.attack(**unknown)
            self.assertEqual(before + 1, len(self.mails), unknown)

    def test_a_quiet_one_does_not_use_up_the_email_of_an_attack(self):
        self.report()
        self.attack(rssi=-50)
        self.now += 600
        self.attack(rssi=-75)
        self.assertEqual(["[WIDS] Deauthentication flood detected"], [m[0] for m in self.mails])

    def test_copy_of_the_network(self):
        self.report()
        twin = dict(event="evil_twin", v=2, mac=NEIGHBOUR, enc="OPEN", rssi=-45, channel=6, count=1)
        self.ok(twin)
        self.assertIn("It has no password", self.mails[0][1])
        self.now += 2 * DAY
        self.aws.table.items[("MUTE", int(NEIGHBOUR.replace(":", ""), 16))] = {"device": "MUTE", "mac": NEIGHBOUR}
        self.ok(twin)
        self.assertEqual(1, len(self.mails))                      # "This is mine" keeps it quiet

    def test_a_copy_as_strong_as_the_router_is_mailed(self):
        """Being as strong as the router only excuses "disconnect" messages, never a second access point."""
        self.report()
        self.ok(dict(event="evil_twin", v=2, mac=NEIGHBOUR, enc="WPA2", rssi=-48, router_rssi=-48, channel=6, count=1))
        self.assertEqual(["[WIDS] Evil-twin access point detected"], [m[0] for m in self.mails])

    def test_a_copy_cannot_hide_behind_a_cleared_list(self):
        """"Clear all" leaves its notes under the numbers 1 and 2, and anybody can give a fake access point such an address."""
        self.report()
        for note in (1, 2):
            self.aws.table.put_item(Item={"device": "MUTE", "ts": note, "since": self.now})
            self.ok(dict(event="evil_twin", v=2, mac=f"00:00:00:00:00:0{note}", enc="OPEN", rssi=-40, channel=6, count=1))
        self.assertEqual(2, len(self.mails))
        self.assertEqual(2, len(self.aws.table.of("WIDS_ESP32")))

    def test_new_access_point_with_our_password(self):
        self.report()
        self.days_later(1.1)
        self.mails.clear()
        self.now += 60
        self.report(mac=NEIGHBOUR, aps=[ROUTER, NEIGHBOUR])
        self.now += 60
        self.report(mac=NEIGHBOUR, aps=[ROUTER, NEIGHBOUR])
        self.assertEqual(["[WIDS] New access point detected"], [m[0] for m in self.mails])
        self.now += 60
        self.report(aps=[ROUTER, NEIGHBOUR, "62:11:22:33:44:55"])  # the router's own second address
        self.assertEqual(1, len(self.mails))

    def test_a_test_always_arrives(self):
        for _ in range(3):
            self.now += 5
            self.ok(dict(event="test_trigger", v=2, mac=ROUTER))
        self.assertEqual(3, len(self.mails))


class Trouble(Case):
    def test_email_is_broken(self):
        self.aws.sns.broken = True
        self.report()
        self.ok(dict(event="deauth_flood", v=2, mac=ROUTER, count=300))
        self.assertEqual(["failed"], [a["mail"] for a in self.aws.table.of("WIDS_ESP32")])
        self.days_later(1.1)
        phone = self.host(PHONE, "192.168.1.21", dn="Pixel-8")
        self.now += 60
        self.report(phone)
        self.aws.sns.broken = False
        self.now += 300
        self.report(phone)                                        # the next report tries again
        self.assertEqual(1, len([m for m in self.mails if "New device" in m[0]]))

    def test_permissions_not_updated_yet(self):
        self.aws.table.denied = {"GetItem", "Query", "UpdateItem"}
        self.report()
        for _ in range(3):
            self.ok(dict(event="deauth_flood", v=2, mac=ROUTER, count=300))
        self.assertEqual(1, len(self.mails))

    def test_no_table_at_all(self):
        self.start(TABLE_NAME="")
        self.report()
        self.ok(dict(event="deauth_flood", v=2, mac=ROUTER, count=300))
        self.assertEqual((1, 1), (len(self.mails), self.aws.cw.count))

    def test_without_the_table_nothing_is_kept_quiet(self):
        """There is no app then that could show it."""
        self.start(TABLE_NAME="")
        self.ok(dict(event="deauth_flood", v=2, mac=ROUTER, count=300, rssi=-50, router_rssi=-50))
        self.assertEqual(1, len(self.mails))

    def test_long_lists_come_in_pages(self):
        self.aws.table.page = 3
        hosts = [self.host(f"2A:00:00:00:01:{i:02X}", f"192.168.1.{30 + i}") for i in range(20)]
        self.report(*hosts)
        self.days_later(1.5, *hosts)
        self.assertEqual(1, len(self.mails))
        self.assertEqual(22, len(self.aws.table.of("DEV")))

    def test_who_may_send(self):
        self.assertEqual(401, self.post({}, token="wrong")["statusCode"])
        self.assertEqual(401, self.post({}, token="ü")["statusCode"])
        self.assertEqual(400, self.post("{broken", raw=True)["statusCode"])
        self.assertEqual(200, self.post("[1, 2]", raw=True)["statusCode"])
        body = base64.b64encode(json.dumps({"event": "test_trigger", "v": 2}).encode()).decode()
        r = self.fn.lambda_handler({"rawPath": "/", "headers": {"authorization": "Bearer ingest-secret"}, "body": body, "isBase64Encoded": True}, None)
        self.assertEqual((200, 1), (r["statusCode"], len(self.mails)))
        self.start(INGEST_TOKEN="")
        self.assertEqual(401, self.post({}, token="")["statusCode"])

    def test_mqtt_messages_work_too(self):
        self.assertEqual("alert", self.fn.lambda_handler({"event": "test_trigger", "v": 2}, None)["status"])

    def test_hostile_names(self):
        self.report()
        self.days_later(1.1)
        self.mails.clear()
        self.now += 60
        self.report(self.host(PHONE, "192.168.1.21", dn="Evil\nSubject: x\r\n<script>alert(1)</script>" + "A" * 300))
        subject, text = self.mails[0]
        self.assertNotIn("\n", subject)
        self.assertNotIn("\nSubject: x", text)
        self.assertLessEqual(len(self.device(PHONE)["dn"]), 32)

    def test_nonsense_never_crashes_it(self):
        rnd = random.Random(7)
        junk = [None, True, -1, 10 ** 60, "", "x" * 500, "NaN", [], {}, [None], {"a": {"b": []}}, "AA:BB:CC:DD:EE:FF", "\x00\n", 3.7]
        fields = ["mac", "aps", "hosts", "self", "gw", "near", "crash", "up", "ran", "boot", "step", "sweeps", "rssi", "count", "secs", "age", "ts",
                  "target", "enc", "devices", "channel", "v", "event", "sw"]
        host_fields = ["m", "i", "s", "j", "dn", "dv", "do", "wn", "mt", "mn", "mm", "us", "ut"]
        for i in range(3000):
            event = {"event": rnd.choice(["heartbeat", "device_online", "deauth_flood", "evil_twin", "unknown_device", "test_trigger", "device_list"]),
                     "v": rnd.choice([1, 2]), "mac": ROUTER}
            for f in rnd.sample(fields, rnd.randint(1, 8)):
                event[f] = rnd.choice(junk)
            if rnd.random() < 0.6:
                event["hosts"] = [{f: rnd.choice(junk + [PHONE, LAPTOP]) for f in rnd.sample(host_fields, 6)} for _ in range(3)]
            self.now += rnd.choice([1, 300, 5000])
            r = self.post(event)
            self.assertEqual(200, r["statusCode"], event)


if __name__ == "__main__":
    unittest.main()
