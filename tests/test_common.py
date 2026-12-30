"""
test_common.py — what is this device, and is every alert explained?
"""

import itertools
import re
import unittest

import fake_aws  # noqa: F401  (adds cloud/shared to the path)
import wids_common as w

PRIVATE, INTEL, NOBODY = "2A:01:02:03:04:05", "38:7A:0E:01:02:03", "70:01:02:03:04:05"


class WhatIsIt(unittest.TestCase):
    def check(self, kind, sure, title=None, /, **d):            # "kind" can also be a field of the device
        d.setdefault("mac", PRIVATE)
        a = w.identify(d)
        self.assertEqual((kind, sure), (a["kind"], a["sure"]), f"{d} -> {a}")
        if title:
            self.assertIn(title, a["title"], d)
        self.assertTrue(a["why"] and not a["why"].endswith("."), a)

    def test_names(self):
        for name, kind, title in (
                ("iPhone", "phone", "iPhone"), ("Rayans-iPhone", "phone", "iPhone"), ("iPad", "tablet", "iPad"), ("Galaxy-S23", "phone", "Samsung"),
                ("S23-Ultra-von-Ali", "phone", "Samsung"), ("SM-S918B", "phone", "Samsung"), ("Galaxy-Tab-S8", "tablet", "Samsung"), ("SM-X700", "tablet", "Samsung"),
                ("Galaxy-Watch5", "watch", "Samsung"), ("SM-R900", "watch", "Samsung"), ("SM-L310", "watch", "Samsung"), ("Watch", "watch", "Watch"), ("Pixel-8", "phone", "Pixel"), ("Redmi-Note-12", "phone", "Xiaomi"), ("POCO-X5", "phone", "Xiaomi"),
                ("HUAWEI_P30_lite-1a2b3c", "phone", "Huawei"), ("HUAWEI-MateBook-D", "computer", ""), ("HONOR-90", "phone", ""), ("OPPO-Reno8", "phone", ""),
                ("android-1234567890abcdef", "phone", "Android"), ("DESKTOP-4F5G6H", "computer", "Windows"), ("LAPTOP-ABC", "computer", ""),
                ("Alis-MacBook-Air", "computer", "Mac"), ("Alis-MBP", "computer", "Mac"), ("PS5-123ABC", "console", "PlayStation"), ("XboxOne", "console", "Xbox"),
                ("BRAVIA-4K-UR2", "tv", "Sony"), ("LGwebOSTV", "tv", "LG"), ("Samsung-TV", "tv", "Samsung"), ("living_room_tv", "tv", ""), ("MiTV-AXSO0", "tv", ""),
                ("Chromecast", "tv", ""), ("HP123ABC", "printer", ""), ("EPSON-L3250", "printer", ""), ("ESP_0A1B2C", "gadget", ""), ("shellyplug-s-1", "gadget", ""),
                ("Tapo_C200", "camera", ""), ("raspberrypi", "computer", "Linux")):
            self.check(kind, 2, title, dn=name)

    def test_the_device_says_it_itself(self):
        self.check("phone", 2, "iPhone", mm="iPhone15,3")
        self.check("tv", 2, "Apple TV", mm="AppleTV11,1")
        self.check("computer", 2, "MacBook", mm="MacBookPro18,1")
        self.check("speaker", 2, "HomePod", mm="AudioAccessory5,1")
        self.check("speaker", 2, "Google Home Mini", mm="Google Home Mini", mt="googlecast")
        self.check("tv", 2, "BRAVIA", mm="BRAVIA 4K", mt="googlecast,androidtvremote2")
        self.check("printer", 2, "Envy", mm="HP Envy 6000", mt="ipp")
        self.check("tv", 2, "LG TV", us="Linux/4.4 UPnP/1.0 webOS TV/1.0")
        self.check("console", 2, "Xbox", us="Microsoft-Windows/10.0 UPnP/1.0 Xbox")

    def test_how_it_asked_for_its_address(self):
        self.check("computer", 2, "Windows", dv="MSFT 5.0")
        self.check("phone", 2, "Android", dv="android-dhcp-14")
        self.check("phone", 2, "Samsung", mac="5C:0A:5B:01:02:03", maker="Samsung", dv="android-dhcp-13")
        self.check("phone", 2, "iPhone, iPad or Mac", do="1,121,3,6,15,108,114,119,252")
        self.check("computer", 2, "Windows", wn="SOMEBODY")

    def test_the_maker_only(self):
        self.check("console", 2, "PlayStation", mac="04:F7:78:01:02:03", maker="Sony PlayStation")
        self.check("computer", 1, "Laptop or PC", mac=INTEL, maker="Intel")
        self.check("gadget", 2, "Smart home", mac=NOBODY, maker="Espressif")
        self.check("other", 0, "ACME device", mac=NOBODY, maker="ACME")

    def test_nothing_known_is_said_honestly(self):
        self.check("phone", 1, "Phone or tablet")
        self.check("other", 0, "Not identified yet", mac=NOBODY)

    def test_the_user_knows_best(self):
        self.check("tv", 2, "TV", dn="iPhone", kind="tv")
        self.check("router", 2, "Your router", role="router", kind="tv")

    def test_strange_input(self):
        for bad in ("", "\x00", "x" * 5000, "((((", "[a-z", "تلفاز", "-" * 60):
            for field in ("dn", "wn", "mn", "mm", "mt", "us", "ut", "dv", "do", "maker"):
                a = w.identify({"mac": NOBODY, field: bad})
                self.assertIn(a["sure"], (0, 1, 2))
                self.assertLess(len(a["title"]), 100)

    def test_makers(self):
        for full, short in (("HUAWEI TECHNOLOGIES CO.,LTD", "Huawei"), ("Beijing Xiaomi Mobile Software Co., Ltd", "Xiaomi"), ("Intel Corporate", "Intel"),
                            ("Sony Interactive Entertainment Inc.", "Sony PlayStation"), ("ACME Lamps Co., Ltd.", "ACME Lamps"), ("", "")):
            self.assertEqual(short, w.short_maker(full))
        self.assertTrue(all(re.fullmatch(r"([0-9A-F]{2}:){2}[0-9A-F]{2}", p) for p in w.MAKERS))
        self.assertFalse([p for p in w.MAKERS if w.is_private(p + ":00:00:00")])


class Names(unittest.TestCase):
    def test_which_name_is_shown(self):
        self.assertEqual("My PC", w.display_name({"mac": INTEL, "name": "My PC", "wn": "X"}))
        self.assertEqual("Galaxy-S23", w.display_name({"mac": PRIVATE, "dn": "Galaxy-S23"}))
        self.assertEqual("Laptop or PC (02:03)", w.display_name({"mac": INTEL, "maker": "Intel"}))
        self.assertEqual("Phone or tablet (04:05)", w.display_name({"mac": PRIVATE, "mn": "9f3c1a2b4d5e6f708192a3b4c5d6e7f8"}))

    def test_links_in_a_circle_end(self):
        devices = {m: {"mac": m, "same_as": n} for m, n in ((PRIVATE, INTEL), (INTEL, NOBODY), (NOBODY, PRIVATE))}
        self.assertIn(w.find_root(PRIVATE, devices), devices)
        w.display_name(devices[PRIVATE], devices)

    def test_names_that_say_nothing(self):
        for name in ("iPhone", "iPad", "Android", "Galaxy", "localhost", "unknown", "PC", "TV", "--", "ESP_12AB", "Watch", "Apple Watch", "MacBook-Pro",
                     "Galaxy-S23-Ultra", "SM-R900", "SM-A576B", "Pixel-8-Pro", "Redmi-Note-12", "POCO-X6-Pro-5G", "OnePlus-12", "CPH2451", "HUAWEI_P30_lite"):
            self.assertEqual("", w.telling_name({"dn": name}), name)          # thousands of phones say the same
        for name in ("Dads-Galaxy-S23", "android-1234567890abcdef", "SARA-LAPTOP", "Moms-A57", "iPhone-von-Max", "Sarahs-Pixel-8", "DESKTOP-7QK2B1C"):
            self.assertEqual(name, w.telling_name({"dn": name}))

    def test_what_is_no_name_at_all(self):
        """The rest of an Arabic name, addresses, and what apps on a PlayStation or a TV call themselves."""
        for name in ("(2)", "SpZc-0A1B2C", "---", "42", "a1b2c3d4e5f60718", "me@home", PRIVATE):
            self.assertEqual("", w.own_name({"dn": name}), name)
            self.assertEqual("TV-Kitchen", w.own_name({"mn": name, "wn": "TV-Kitchen"}))        # then the next one counts
        for name in ("Q8", "Living Room (2)", "\u063a\u0631\u0641\u0629"):
            self.assertEqual(name, w.own_name({"dn": name}))
        self.assertEqual("PlayStation (02:03)", w.display_name({"mac": "04:F7:78:01:02:03", "maker": "Sony PlayStation", "mn": "SpZc-0A1B2C"}))
        self.assertEqual("Apple TV (02:03)", w.display_name({"mac": "3C:59:1E:01:02:03", "mn": "(2)", "mm": "AppleTV14,1", "mt": "airplay"}))


class SameDevice(unittest.TestCase):
    def test_how_often_it_was_here(self):
        history = {}
        for hour in (*range(17, 24), *range(41, 48), *range(65, 72)):         # three evenings
            history = w.was_here(history, (24 * 9000 + hour) * 3600)
        phone = {"mac": PRIVATE, "hours": history}
        self.assertEqual((3, 17), (w.days_here([phone]), w.longest_break([phone])))
        self.assertEqual((True, 2 * 17 * 3600), (w.Phone([phone], {}).lives_here, w.Phone([phone], {}).usual))
        for visitor in ({"mac": PRIVATE}, {"mac": PRIVATE, "hours": w.was_here({}, 1_800_000_000)}):
            self.assertEqual((len(visitor) - 1, 0), (w.days_here([visitor]), w.longest_break([visitor])))
            self.assertEqual((False, 86400), (w.Phone([visitor], {}).lives_here, w.Phone([visitor], {}).usual))
            self.assertTrue(w.Phone([visitor, {"mac": INTEL, "name": "Aunt"}], {}).lives_here)

    def test_the_way_to_the_entry(self):
        devices = {"A": {"mac": "A"}, PRIVATE: {"mac": PRIVATE, "same_as": INTEL}, INTEL: {"mac": INTEL, "same_as": NOBODY}, NOBODY: {"mac": NOBODY, "same_as": "11:11:11:11:11:11"}}
        self.assertEqual([PRIVATE, INTEL, NOBODY], w.links(PRIVATE, devices))     # the last one hangs on an entry that was deleted
        self.assertEqual({"A": 1, NOBODY: 3}, {root: len(group) for root, group in w.groups_of(devices).items()})

    def test_who_looks_like_whom(self):
        iphone = {"mac": PRIVATE, "dn": "iPhone", "do": "1,121,3"}
        self.assertEqual(w.looks(iphone), w.looks(dict(iphone, mac="BE:01:02:03:04:06", ip="192.168.1.7")))
        self.assertNotEqual(w.looks(iphone), w.looks(dict(iphone, do="1,3,6")))
        for nobody in (dict(iphone, mac=INTEL), dict(iphone, role="router"), {"mac": PRIVATE, "dn": "iPhone"}, {"mac": PRIVATE}):
            self.assertIsNone(w.looks(nobody))


    def test_who_it_could_be(self):
        """An iPhone came just now. Which one is it? One that left before, looks the same, and lives here."""
        t, number = 1_800_000_000, itertools.count(1)

        def phone(left, days=5, **more):                          # left: so many hours ago
            history, last = {}, t - left * 3600
            for n in reversed(range(days)):
                history = w.was_here(history, last - n * 86400)
            return dict({"mac": "BE:00:00:00:00:%02X" % next(number), "dn": "iPhone", "do": "1,121,3", "first": last - days * 86400, "last": last, "hours": history}, **more)

        near, far, visitor, trip = phone(2), phone(9), phone(1, days=1), phone(100)
        old, here, android, computer, apart = phone(8 * 24), phone(3), phone(3, do="1,3,6"), phone(3, mac=INTEL), phone(3, apart=[PRIVATE])
        for others, usual, hint in (
                ([near], [near], [near]), ([far, near], [near, far], [near, far]),
                ([visitor, near], [near], [near]), ([visitor], [visitor], []),                       # visitors count only when nobody else fits
                ([trip], [], [trip]), ([old], [], []), ([here, android, computer, apart], [], [])):
            devices = {d["mac"]: d for d in [*others, dict(phone(0), mac=PRIVATE, first=t)]}
            phones = w.phones_of(devices, {here["mac"], PRIVATE})
            for expected, as_usual in ((usual, True), (hint, False)):
                self.assertEqual([d["mac"] for d in expected], w.could_be(PRIVATE, phones, as_usual), (as_usual, others))
        self.assertEqual([], w.could_be("nobody", {}))


class Hours(unittest.TestCase):
    NOON = 1_800_000_000 // 3600 * 3600

    def seen(self, history, now):
        """Read it like the page does: how many hours ago was it here?"""
        newest, bits = w.hours_of([history])
        return [now // 3600 - newest + k for k in range(200) if int(bits, 16) >> k & 1]

    def test_which_hours(self):
        history, now = None, self.NOON
        for hour in (0, 1, 2, 5, 5, 6):
            history = w.was_here(history, now + hour * 3600 + 1700)
        self.assertEqual([0, 1, 4, 5, 6], self.seen(history, now + 6 * 3600))
        self.assertEqual([0, 1, 2, 4, 5, 6], self.seen(w.was_here(history, now + 4 * 3600), now + 6 * 3600))      # told late: still the right hour

    def test_only_the_last_week(self):
        history, now = None, self.NOON
        for hour in range(400):
            history = w.was_here(history, now + hour * 3600)
        self.assertEqual(list(range(168)), self.seen(history, now + 399 * 3600))
        self.assertLessEqual(len(history["bits"]), 42)
        self.assertEqual([0], self.seen(w.was_here(history, now + 10 ** 9), now + 10 ** 9))                       # long away: starts again
        self.assertEqual(history, w.was_here(history, now))                                                       # older than a week: not kept

    def test_two_addresses_of_one_phone(self):
        old, new = w.was_here(None, self.NOON), w.was_here(None, self.NOON + 3 * 3600)
        for order in ([old, new], [new, old], [None, new, {}, old]):
            newest, bits = w.hours_of(order)
            self.assertEqual((self.NOON // 3600 + 3, 0b1001), (newest, int(bits, 16)))

    def test_nonsense(self):
        for bad in (None, {}, "x", 5, {"h": "x", "bits": "zz"}, {"h": None, "bits": None}):
            self.assertEqual([0, "0"], w.hours_of([bad]))
            self.assertEqual({"h": self.NOON // 3600, "bits": "1"}, w.was_here(bad, self.NOON))


class Explained(unittest.TestCase):
    def test_every_alert_says_what_is_it_bad_and_what_to_do(self):
        facts = dict(mac=PRIVATE, count=300, secs=5, rssi=-70, router_rssi=-50, target="FF:FF:FF:FF:FF:FF", channel=6, enc="OPEN", gap=9000, boot="weak_power",
                     ran=3000, who="Dad's phone", devices=[{"mac": PRIVATE, "ip": "192.168.1.9"}])
        for kind in w.TITLES:
            for f in (facts, {}):
                e = w.explain(kind, f)
                self.assertTrue(e["title"] and e["what"] and e["bad"] and e["do"], kind)
                self.assertIn(e["level"], ("act", "look", "fine"))
                subject, text = w.mail(kind, f, "Sun 27 Dec, 20:00", "https://example.test/")
                self.assertTrue(subject.isascii() and len(subject) < 100, subject)
                self.assertNotRegex(text, r"None|\{|\}|  \.|\( ?\)|nan", kind)

    def test_an_alert_has_one_name(self):
        """The names of the first version: the owner wants them kept. The email uses the same ones as the app."""
        for kind, name in (("deauth_flood", "Deauthentication flood"), ("disassoc_flood", "Disassociation flood"),
                           ("evil_twin", "Evil-twin access point"), ("test_trigger", "Test alert")):
            self.assertEqual(name, w.explain(kind, {})["title"])
        self.assertEqual("[WIDS] Deauthentication flood detected", w.mail("deauth_flood", {})[0])
        for kind in w.TITLES:
            self.assertTrue(w.mail(kind, {})[0].startswith("[WIDS] " + w.explain(kind, {})["title"]), kind)

    def test_every_failed_upload_has_a_reason(self):
        for why in ("memory", "address", "connection", "encryption -32512", "answer 500", "http -11"):
            self.assertTrue(w.trouble(why).endswith("."), why)
        self.assertIn("-32512", w.trouble("encryption -32512"))
        self.assertEqual("", w.trouble(""))
        self.assertEqual("", w.trouble("something else"))

    def test_every_restart_has_a_reason(self):
        for boot in w.RESTARTS:
            self.assertIn(w.RESTARTS[boot], "\n".join(w.explain("sensor_back", {"gap": 4000, "boot": boot})["what"]))

    def test_times(self):
        for s, text in ((0, "0 seconds"), (89, "89 seconds"), (90, "2 minutes"), (3600, "60 minutes"), (5400, "1 hour 30 min"), (7200, "2 hours"),
                        (90000, "25 hours"), (400000, "4 days"), (-5, "0 seconds")):
            self.assertEqual(text, w.ago(s))


if __name__ == "__main__":
    unittest.main()
