"""
simulate_home.py — does every phone stay one entry, although it changes its address?

    python tools/simulate_home.py          a made-up family for 20 days (takes about ten seconds)
    python tools/simulate_home.py 30 7     30 days, and another family (any number)

The router has two WiFi names, so most phones have two addresses, and three of them make up new ones every
two weeks. They switch between the names, fall asleep, go to work, and visitors come with an iPhone that
looks like all the others. The sensor misses some of that, as it does in real life.

Nothing is sent to AWS. The reports go through the real alert handler; only the AWS services are
stand-ins (tests/fake_aws.py).
"""

import random
import sys
from collections import Counter
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tests"))
from fake_aws import Aws  # noqa: E402

HOUR, DAY, STEP = 3600, 86400, 20
START = 1_800_000_000 // DAY * DAY
ROUTER, SENSOR = "60:3D:29:00:00:01", "24:0A:C4:00:00:02"
IPHONE = dict(dn="iPhone", do="1,121,3,6,15,108,114,119,252")
ANDROID = dict(dn="Uncles-A57", dv="android-dhcp-15", do="1,3,6,15,26,28,51,58,59,43,114,108")
WATCH = dict(dn="Watch", do="1,121,3,6,15,108,114,119")


class Phone:
    def __init__(self, dice, owner, facts=IPHONE, names=1, rotates=False, answers=0.8, switches=0.0):
        self.dice, self.owner, self.facts, self.names, self.rotates = dice, owner, facts, names, rotates
        self.answers, self.switches = answers, switches           # asleep it misses questions; so often an hour it takes the other WiFi name
        self.home, self.wifi, self.mac, self.made_up, self.shift = [], None, "", {}, dice.randrange(14 * DAY)

    def connect(self, now):
        self.wifi = self.dice.randrange(self.names) if self.wifi is None else (self.wifi + 1) % self.names
        which = self.wifi, (now + self.shift) // (14 * DAY) if self.rotates else 0
        if which not in self.made_up:
            self.made_up[which] = "%02X:%s" % (self.dice.randrange(16) * 16 + 2, ":".join("%02X" % self.dice.randrange(256) for _ in range(5)))
        self.mac = self.made_up[which]


def family(dice, days):
    """Six phones, and visitors on some of the days. home: from when to when is it here?"""
    phones = [Phone(dice, "Dad", names=2, rotates=True, switches=0.08), Phone(dice, "Mom", names=2, answers=0.6, switches=0.15),
              Phone(dice, "Son", rotates=True, answers=0.95), Phone(dice, "Daughter", names=2, answers=0.3, switches=0.05),
              Phone(dice, "Uncle", ANDROID, names=2, switches=0.2), Phone(dice, "Watch", WATCH, rotates=True, answers=0.5)]
    for p in phones:
        came = START
        for day in range(days):
            hour = lambda a, b: START + day * DAY + int(dice.uniform(a, b) * HOUR)
            if day % 7 < 5 and dice.random() < 0.9:               # at work or at school
                p.home.append((came, hour(6.5, 9)))
                came = hour(13, 17)
            if dice.random() < 0.6:                               # out in the evening
                p.home.append((came, hour(17.5, 19)))
                came = hour(19.1, 21.5)
        p.home.append((came, START + days * DAY))
    visitors = []
    for day in range(1, days):
        if dice.random() < 0.3:
            again = visitors and dice.random() < 0.4
            v = dice.choice(visitors) if again else Phone(dice, f"Visitor {len(visitors) + 1}")
            visitors += [] if again else [v]
            came = START + day * DAY + int(dice.uniform(11, 21) * HOUR)
            v.home.append((came, came + int(dice.uniform(0.4, 5) * HOUR)))
    return phones, visitors


def simulate(days, number):
    dice, now, aws = random.Random(number), START, Aws()
    phones, visitors = family(dice, days)
    list_, reported, due, sweeps, read = {}, 0, START, 0, 0       # what the sensor knows, and when it reports
    owner, first_seen, first_mail, checks, too_many, mixed = {}, {}, {}, 0, 0, 0
    with mock.patch("time.time", lambda: now), mock.patch("builtins.print", lambda *a, **k: None):
        cloud = aws.load("wids-alert-handler", MAKER_LOOKUP="off")
        for now in range(START, START + days * DAY, STEP):
            night = not 6 <= now % DAY / HOUR < 24
            for p in phones + visitors:
                here = any(a <= now < b for a, b in p.home)
                if not here:
                    p.wifi = None
                elif p.wifi is None or p.names > 1 and not night and dice.random() < p.switches * STEP / HOUR:
                    p.connect(now)
                    owner[p.mac] = p
                    first_seen.setdefault(p, now)
                    if dice.random() < 0.95:                      # one in twenty is missed
                        list_[p.mac] = dict(facts=p.facts, joined=now, last=now)
                        due = min(due, max(now + 9, reported + 20))
                known = here and p.mac in list_ and now - list_[p.mac]["last"] <= 900
                if here and now % (60 if known else 300) == 0 and dice.random() < (p.answers if night else 0.9):
                    list_.setdefault(p.mac, dict(facts={}, joined=now, last=now))["last"] = now
            sweeps += now % 300 == 0
            if now < due:
                continue
            reported, due = now, now + 300
            cloud.lambda_handler(dict(
                device="WIDS_ESP32", event="heartbeat", v=2, mac=ROUTER, aps=[ROUTER], rssi=-48, channel=6, gw="192.168.1.1", up=100000, boot="power", sweeps=sweeps,
                self=dict(mac=SENSOR, ip="192.168.1.2"), hosts=[dict(m=ROUTER, i="192.168.1.1", s=3), *[
                    dict(m=mac, i=f"192.168.1.{n}", s=now - k["last"], j=now - k["joined"], **k["facts"])
                    for n, (mac, k) in enumerate(list_.items(), 20) if now - k["last"] <= 900]]), None)
            for _, text in aws.sns.mails[read:]:
                for mac in owner:
                    if mac in text:
                        first_mail.setdefault(owner[mac], now)
            read = len(aws.sns.mails)
            devices = {d["mac"]: d for d in aws.table.of("DEV") if not d.get("role")}
            entries = {}
            for mac in devices:
                entries.setdefault(cloud.find_root(mac, devices), set()).add(owner[mac])
            checks += 1
            too_many += sum(n - 1 for p, n in Counter(p for e in entries.values() for p in e).items() if p in phones)
            mixed += any(len(e) > 1 for e in entries.values())
    ours = sum(1 for e in entries.values() if e & {*phones})
    young = sum(1 for p in phones for n in [[r for r, e in entries.items() if p in e]] if len(n) > 1 and max(int(devices[r]["first"]) for r in n) > now - 3 * DAY)
    came = [v for v in visitors if v in first_seen]
    late = [(first_mail[v] - first_seen[v]) // 60 for v in came if v in first_mail and first_seen[v] > START + DAY + HOUR]
    print(f"{days} days, family {number}: {len(phones)} phones with {sum(len(p.made_up) for p in phones)} addresses, and {len(came)} visitors\n"
          f"  entries in the app at the end   {ours} for the {len(phones)} phones" + (f" ({young} changed its address less than three days ago)" if young else "") + f", {len(entries) - ours} for the visitors\n"
          f"  entries too many on average     {too_many / checks:.1f}\n"
          f"  two people in one entry         {mixed / checks:.0%} of the time (phones that look exactly the same)\n"
          f"  visitors without an email       {sum(v not in first_mail for v in came)}" + (f"   (it came after {max(late)} minutes at the latest)" if late else ""))


if __name__ == "__main__":
    simulate(int(sys.argv[1]) if len(sys.argv) > 1 else 20, int(sys.argv[2]) if len(sys.argv) > 2 else 1)
