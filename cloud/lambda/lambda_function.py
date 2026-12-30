"""
WIDS alert handler — AWS Lambda (Python).

The sensor sends two kinds of messages here, over HTTPS (Lambda Function URL) or
over MQTT (AWS IoT rule):

  reports  every 5 minutes: "I am alive", how the sensor is doing, and which
           devices are on the network right now
  alerts   an attack, a copy of the network, or a test

This function keeps the records, and it alone decides what is worth an email:

  - a device is "new" when it was never on the network before. The first day is for
    getting to know the network: one summary at the end, no email per device;
  - a phone that comes back under another made-up address is joined to the phone you
    know, so it stays one entry (see "One phone, several addresses" below). Computers
    are never joined by themselves: two can have the same name;
  - the same thing is mailed once per 24 hours, however often it happens;
  - messages of other WiFi networks are not alerts at all;
  - a flood of "you are disconnected" that is about as strong as the router's own signal
    comes most likely from the router itself (it restarts, updates or resets its WiFi). The
    app lists it, but there is no email;
  - "the sensor is back" is only an email, the app does not list it.

It never stops anybody from connecting. Only the router decides who gets in.

Table `WidsAlerts` (partition key `device`, sort key `ts`, a Number):
  <sensor>/<time>     one alert (90 days)
  DEV/<address>       one device, and at which hours of the last week it was connected;
                      its name and type belong to the user and are only written by the
                      dashboard. same_as: it is the same device as this one; linked: who
                      said so ("user", "auto" or "later"). apart: addresses that are other
                      devices for sure: they were here at the same time, or you said so
  PRESENCE/0          who is connected now
  LASTSEEN/0          when the sensor was last heard, and how it is doing
  MAILED/<hash>       what was mailed, so it is not mailed again
  META/0              end of the learning day, known access points
  MUTE/<address>      access points the user called "mine"
  MUTE/1, MUTE/2      when the user cleared the alerts, and the devices
  DEVICELIST/0        the list of the first sensor program (only read)

Environment:  SNS_TOPIC_ARN, TABLE_NAME, INGEST_TOKEN     required
              DASHBOARD_URL      link in the emails
              UTC_OFFSET_HOURS   time zone of the emails (3)
              MAKER_LOOKUP       "off" = never ask api.macvendors.com who made a device
Permissions:  lambda-sns-policy.json.   Timeout: 15 seconds.
Keep this function OUT of a VPC: that would need a paid NAT gateway.
"""

import base64
import hashlib
import hmac
import itertools
import json
import os
import time
import urllib.error
import urllib.request

import boto3
from boto3.dynamodb.conditions import Key

from wids_common import (BACK_WITHIN, DEVICES_CLEARED, MAKERS, REAL_FLOOD, as_int, clean, clock, could_be, display_name, find_root, groups_of, is_kept,
                         is_private, links, looks, mac_number, mac_of, mail, phones_of, same_box, seen_together, sent_by_router, short_maker,
                         telling_name, was_here)

sns = boto3.client("sns")
cw = boto3.client("cloudwatch")
ddb = boto3.resource("dynamodb")

TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")
TABLE_NAME = os.environ.get("TABLE_NAME", "")
DASHBOARD_URL = clean(os.environ.get("DASHBOARD_URL", ""), 200)
MAKER_LOOKUP = os.environ.get("MAKER_LOOKUP", "on").lower() != "off"
try:
    UTC_OFFSET = float(os.environ.get("UTC_OFFSET_HOURS", "3"))
except ValueError:
    UTC_OFFSET = 0.0

DAY = 86400
LEARN_FOR = DAY               # the first day: get to know the network
SILENT_FOR = 30 * 60          # not heard for this long = it was offline
SILENT_FOR_OLD = 65 * 60      # the first program only reported every 30 minutes
MAIL_AGAIN = DAY              # the same thing is mailed once per day
KEEP_ALERTS = 90 * DAY
KEEP_UNNAMED = 180 * DAY      # a device without a name is forgotten after half a year,
KEEP_NAMELESS = 45 * DAY      # and a made-up address that only said "iPhone" earlier: it most likely never comes back
AT_ONCE = 180                 # a phone that changes its address is back within three minutes
SETTLED = 3 * DAY             # nobody saw the change? Then the new address must stay this long, and the old one stay away

FLOODS = ("deauth_flood", "disassoc_flood")
ALERTS = FLOODS + ("evil_twin", "unknown_device", "test_trigger")
REPORTS = ("heartbeat", "device_online")
EVERYONE = "FF:FF:FF:FF:FF:FF"

# What the sensor may tell about a device: short name -> longest text kept.
FACTS = {"dn": 32, "dv": 32, "do": 48, "wn": 16, "mt": 48, "mn": 32, "mm": 32, "us": 48, "ut": 12}

_mailed_here = {}             # second memory for "already mailed", in case the table cannot be read


# ---------------------------------------------------------------------------
#  Table
# ---------------------------------------------------------------------------
def _table():
    return ddb.Table(TABLE_NAME)


def _get(key, number=0):
    return _table().get_item(Key={"device": key, "ts": number}).get("Item") or {}


def _put(item, **more):
    _table().put_item(Item=item, **more)


def _all(key):
    items, start = [], {}
    while True:
        page = _table().query(KeyConditionExpression=Key("device").eq(key), **start)
        items += page.get("Items", [])
        if not page.get("LastEvaluatedKey"):
            return items
        start = {"ExclusiveStartKey": page["LastEvaluatedKey"]}


def _change(key, number, values, remove=()):
    """Write only these fields, so the user's own fields are never touched."""
    names, vals, sets = {}, {}, []
    for i, (field, value) in enumerate(values.items()):
        names[f"#f{i}"], vals[f":v{i}"] = field, value
        sets.append(f"#f{i} = :v{i}")
    expression = "SET " + ", ".join(sets) if sets else ""
    for i, field in enumerate(remove):
        names[f"#r{i}"] = field
    if remove:
        expression += " REMOVE " + ", ".join(f"#r{i}" for i in range(len(remove)))
    args = {"Key": {"device": key, "ts": number}, "UpdateExpression": expression.strip(), "ExpressionAttributeNames": names}
    if vals:
        args["ExpressionAttributeValues"] = vals
    _table().update_item(**args)


def _list(value):
    return value if isinstance(value, list) else []


def _refused(error):
    """The usual reason for a failure after an update: the role lacks a permission."""
    if "AccessDenied" in str(error):
        print("PERMISSION MISSING: paste cloud/lambda/lambda-sns-policy.json into the role's policy.", error)
        return True
    return False


def _save_alert(kind, ts, fields):
    now = int(time.time())                        # an alert can arrive hours after it happened, so both times are kept
    item = {"device": clean(os.environ.get("DEVICE_NAME", "WIDS_ESP32")), "event": kind, "saved": now, "ttl": now + KEEP_ALERTS}
    item.update({k: v for k, v in fields.items() if v not in ("", None)})
    for second in range(20):                      # two alerts in one second: the later one moves on
        try:
            _put(dict(item, ts=ts + second), ConditionExpression="attribute_not_exists(ts)")
            return
        except Exception as e:
            if "ConditionalCheckFailed" not in str(e):
                raise


# ---------------------------------------------------------------------------
#  Email
# ---------------------------------------------------------------------------
def _mail(kind, facts, now, about, ts=None):
    """Send one email, unless the same was mailed within a day: 'sent', 'already' or 'failed'."""
    key = f"{kind}:{about}"
    number = int(hashlib.sha256(key.encode()).hexdigest()[:12], 16)
    last = _mailed_here.get(key, 0)
    if TABLE_NAME:
        try:
            last = max(last, as_int(_get("MAILED", number).get("last")))
        except Exception as e:
            _refused(e) or print("mailed? error:", e)
    if now - last < MAIL_AGAIN:
        print("Not mailed again:", kind)
        return "already"
    try:
        if not TOPIC_ARN:
            raise RuntimeError("the environment variable SNS_TOPIC_ARN is not set")
        subject, text = mail(kind, facts, clock(ts or now, UTC_OFFSET), DASHBOARD_URL)
        sns.publish(TopicArn=TOPIC_ARN, Subject=subject, Message=text)
    except Exception as e:                        # boto3 already tried several times
        print("EMAIL FAILED:", kind, e)
        return "failed"                           # the app shows it instead
    _mailed_here[key] = now
    if TABLE_NAME:
        try:
            _put({"device": "MAILED", "ts": number, "last": now, "ttl": now + 2 * MAIL_AGAIN})
        except Exception as e:
            _refused(e) or print("mailed! error:", e)
    print("Mailed:", kind)
    return "sent"


# ---------------------------------------------------------------------------
#  Alerts
# ---------------------------------------------------------------------------
def _alert(kind, event, now):
    """An attack, a copy of the network or a test: tell the user, then write it down."""
    new_sensor = as_int(event.get("v")) >= 2
    if new_sensor:
        ts = now - as_int(event.get("age"), 0, 0, 30 * DAY)
    else:                                         # the first program sent the time itself, when it knew it
        ts = as_int(event.get("ts"))
        ts = ts if abs(now - ts) < 2 * DAY else now
    mac = mac_of(event.get("mac") or event.get("bssid"))
    fields = {"mac": mac, "count": as_int(event.get("count")), "secs": as_int(event.get("secs")), "rssi": as_int(event.get("rssi")),
              "router_rssi": as_int(event.get("router_rssi")), "channel": as_int(event.get("channel")), "enc": clean(event.get("enc", ""), 12)}
    if kind in FLOODS and not new_sensor and fields["count"] < REAL_FLOOD:
        print("Ignored: far too few messages for an attack")
        return
    if TABLE_NAME:                                # what do we know about the addresses in it?
        try:
            state = _get("LASTSEEN")
            ours = {a for a in list(state.get("aps") or []) + [state.get("home", "")] if a}
            if kind in FLOODS and not new_sensor and ours and mac not in ours:
                print("Ignored: another network, the first program counted those too")
                return
            if kind in FLOODS and not fields["router_rssi"]:
                fields["router_rssi"] = as_int(state.get("rssi"))     # the sensor was thrown out too: take the signal in its last report
            if kind == "unknown_device":
                kind = "join_attempt"             # it reported everybody who asked, not who got in
            if kind == "evil_twin":
                if _get("MUTE", mac_number(mac) if mac else 0).get("mac"):
                    print("Ignored: the user called this access point theirs")
                    return
                fields["same_box"] = any(same_box(mac, a) for a in ours)
            target = fields["target"] = mac_of(event.get("target", ""))
            if target and target != EVERYONE:
                devices = {d["mac"]: d for d in _all("DEV") if d.get("mac")}
                fields["who"] = display_name(devices[target], devices) if target in devices else target
        except Exception as e:                    # the email matters more than the details
            _refused(e) or print("lookup error:", e)

    about = {"join_attempt": "any", "test_trigger": str(now)}.get(kind, mac)          # a test always arrives
    if TABLE_NAME and kind in FLOODS and sent_by_router(fields):
        print("Not mailed: about as strong as the router's own signal")
        fields["mail"] = "none"
    else:
        fields["mail"] = _mail(kind, fields, now, about, ts)
    if TABLE_NAME:
        try:
            _save_alert(kind, ts, fields)
            _change("LASTSEEN", 0, {"updated": now, "last_event": kind})
        except Exception as e:
            _refused(e) or print("save error:", e)


# ---------------------------------------------------------------------------
#  Reports
# ---------------------------------------------------------------------------
def _count_heartbeat():
    """The metric behind the "sensor offline" alarm."""
    try:
        cw.put_metric_data(Namespace="WIDS", MetricData=[{"MetricName": "HeartbeatReceived", "Value": 1.0, "Unit": "Count"}])
    except Exception as e:
        print("metric error:", e)


def _report(kind, event, now):
    before = _get("LASTSEEN")
    last = as_int(before.get("updated"))
    gap = now - last if last else 0
    new_sensor = as_int(event.get("v")) >= 2
    state = {"device": "LASTSEEN", "ts": 0, "updated": now, "last_event": kind, "v": 2 if new_sensor else 1}
    home = mac_of(event.get("mac"))
    state["home"] = home or before.get("home", "")
    state["aps"] = [m for m in map(mac_of, _list(event.get("aps"))) if m][:8] or before.get("aps") or []
    state["starts"] = list(before.get("starts") or [])
    up = as_int(event.get("up"))
    boot = clean(event.get("boot", ""), 12)

    if new_sensor:
        for field in ("rssi", "channel", "up", "restarts", "safe", "rejoins", "offwifi", "fails", "heap", "block", "sweeps", "missed"):
            state[field] = as_int(event.get(field))
        state["why"] = clean(event.get("why", ""), 24)          # the last failed upload
        state["boot"], state["sw"] = boot, clean(event.get("sw", ""), 8)
        state["gw"] = clean(event.get("gw", ""), 15)
        own = event.get("self") if isinstance(event.get("self"), dict) else {}
        state["self"] = {"mac": mac_of(own.get("mac")), "ip": clean(own.get("ip", ""), 15)}
        near = event.get("near") if isinstance(event.get("near"), dict) else {}
        state["near"] = {"mac": mac_of(near.get("mac")), "n": as_int(near.get("n")), "at": now} if near else before.get("near") or {}
        if kind == "device_online":
            start = {"at": now - up, "boot": boot, "step": clean(event.get("step", ""), 12), "ran": as_int(event.get("ran")), "why": state["why"]}
            crash = event.get("crash")
            if isinstance(crash, dict):
                start["crash"] = {k: clean(crash.get(k, ""), 160) for k in ("task", "cause", "at", "calls", "build")}
                print("CRASH RECORD", json.dumps(start["crash"]))
            state["starts"] = ([start] + state["starts"])[:10]
    _put(state)
    print("Report", json.dumps({"kind": kind, "v": state["v"], "gap": gap, "hosts": len(_list(event.get("hosts"))),
                                **{k: state[k] for k in ("up", "boot", "restarts", "rejoins", "fails", "heap", "block", "channel", "rssi", "why") if k in state}}))

    if last and gap >= (SILENT_FOR if new_sensor else SILENT_FOR_OLD):
        facts = {"gap": gap}
        if new_sensor and up < gap + 60:          # it (re)started while it was silent
            facts.update(boot=boot or "other", step=clean(event.get("step", ""), 12), ran=as_int(event.get("ran")), why=state["why"])
        elif not new_sensor and kind == "device_online":
            facts["boot"] = "other"
        _mail("sensor_back", facts, now, str(now))
    if new_sensor:
        _devices(event, state, now)


def _hosts(event):
    """The devices in a report, cleaned: {address: {...}}"""
    hosts = {}
    for h in _list(event.get("hosts"))[:64]:
        if not isinstance(h, dict) or not mac_of(h.get("m")):
            continue
        d = {"mac": mac_of(h["m"]), "ip": clean(h.get("i", ""), 15), "s": as_int(h.get("s"), 0, 0, DAY)}
        if h.get("j") is not None:
            d["j"] = as_int(h["j"], 0, 0)
        d.update({k: clean(h[k], n) for k, n in FACTS.items() if h.get(k)})
        hosts[d["mac"]] = d
    return hosts


def _look_up_maker(mac):
    """Ask who made this device: '' = nobody knows, None = no answer."""
    try:                                          # only the maker's half of the address is sent
        with urllib.request.urlopen(f"https://api.macvendors.com/{mac[:8].replace(':', '-')}", timeout=2) as r:
            return short_maker(r.read(200).decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        return "" if e.code == 404 else None
    except Exception as e:
        print("maker lookup:", e)
        return None


# ---------------------------------------------------------------------------
#  One phone, several addresses
#
#  Only made-up addresses are joined, and only when the phone looks the same under both:
#    auto    at once and without an email. It has a name of its own ("Dads-Galaxy-S23"), or one
#            address fell silent and the other one appeared within three minutes.
#    later   nobody saw the change: it left, and came back with another address. That looks like a
#            visitor, so there is an email. It is joined when the new address stayed for three
#            days (a week if it was away for longer than it usually is) and the old one never came
#            back. If you gave the old one a name, no other device may fit as well.
#  It can be wrong. As soon as both answer at the same time they are two devices: the link is
#  undone, and if there was no email about the second one, it is sent then.
#  A real address does not change, so there the same name proves nothing: anybody can choose a name.
# ---------------------------------------------------------------------------
def _tell_apart(devices, hosts, before, passed, learning):
    """Remember who is here at the same time. One phone cannot answer under two addresses.

    Both must have joined more than ten minutes ago and have answered since the last report, twice in a
    row: this mark stays, and right after a change some routers still answer for the old address.
    """
    awake = lambda h, since: as_int(h.get("s")) < min(since, 300) and as_int(h.get("j"), DAY) > 600
    sure, news = [m for m in hosts if m in before and awake(hosts[m], passed) and awake(before[m], 300) and looks(devices[m])], {}
    came = lambda m: as_int(devices[m].get("first"))
    for a, b in itertools.combinations(sure, 2):
        one, two, way = devices[a], devices[b], set(links(a, devices)) ^ set(links(b, devices))
        if looks(one) != looks(two) or seen_together(one, two):
            continue
        for d, other in ((one, b), (two, a)):
            d["apart"] = [*(d.get("apart") or []), other][-20:]
            news.setdefault(d["mac"], {})["apart"] = d["apart"]
        joined = [m for m in way if devices[m].get("linked") in ("auto", "later")]
        if joined and find_root(a, devices) == find_root(b, devices):           # they were taken for one: undo that
            wrong = max(joined, key=came)
            old, new = sorted((wrong, devices[wrong].pop("same_as")), key=came)
            if devices[wrong].pop("linked") == "auto" and not learning and not is_kept(devices[new]):       # there was no email about the new one yet
                news.setdefault(new, {})["tell"] = devices[new]["tell"] = old
            _change("DEV", mac_number(wrong), {}, remove=("same_as", "linked"))
    for mac, change in news.items():
        _change("DEV", mac_number(mac), change)


def _link(old, new, how, devices):
    """Make one device of two, if nothing speaks against it. The entry with a name stays. Without names it is the new one: that address is
    in use, so a name you give it later is right."""
    old, new, groups = find_root(old, devices), find_root(new, devices), groups_of(devices)
    stays, joins = (old, new) if is_kept(devices[old]) else (new, old)
    if (old == new or is_kept(devices[joins]) or "no" in (devices[old].get("linked"), devices[new].get("linked"))       # "no": version 2.0 wrote that
            or any(seen_together(x, y) for x in groups[old] for y in groups[new])):
        return False
    known = not (devices[old].get("tell") and devices[new].get("tell"))         # one of them is no news: no email
    _change("DEV", mac_number(joins), {"same_as": stays, "linked": how}, remove=("tell",))
    devices[joins].update(same_as=stays, linked=how)
    devices[joins].pop("tell", None)
    if known and devices[stays].pop("tell", None):
        _change("DEV", mac_number(stays), {}, remove=("tell",))
    print("One phone:", joins, "is", stays, how)
    return True


def _join(devices, here, now):
    """Join the addresses of one phone. Returns the new ones where that takes a few more minutes to see."""
    faces, waiting = {}, set()
    for mac, d in devices.items():
        faces.setdefault(looks(d), []).append(mac)
    faces.pop(None, None)
    for (sort, *_), macs in faces.items():
        macs = sorted(macs, key=lambda m: (m in here, as_int(devices[m].get("last"))), reverse=True)[:40]
        root, pairs = {m: find_root(m, devices) for m in macs}, []
        for new, old in itertools.product([m for m in macs if m in here], macs):
            if root[new] == root[old] or seen_together(devices[new], devices[old]):
                continue
            h, o = here[new], here.get(old)
            if o and as_int(o.get("s")) + 10 < as_int(h.get("j"), DAY):
                continue                                                        # the old one answered after the new one came
            left = now - as_int(o.get("s")) if o else as_int(devices[old].get("last"))
            came = [as_int(h.get("came"))] + ([now - as_int(h["j"])] if "j" in h else [])
            if sort == "like" and not any(-30 <= t - left <= AT_ONCE for t in came if t):
                continue
            if o and (sort == "like" or as_int(o.get("s")) < 200):              # silent, but perhaps it only sleeps
                waiting.add(new)
            else:
                pairs.append((left, old, new))
        for left, old, new in sorted(pairs, reverse=True):
            one_to_one = len({root[o] for _, o, n in pairs if n == new}) == len({root[n] for _, o, n in pairs if o == old}) == 1
            if sort == "name" or one_to_one and new not in waiting:
                _link(old, new, "auto", devices)
    _join_later(devices, here, now)
    return waiting


def _join_later(devices, here, now):
    """Phones that came back with a new address when nobody was looking: first those that were away as long as always, then after a trip."""
    for wait, as_usual in (SETTLED, True), (BACK_WITHIN, False):
        phones, found = phones_of(devices, here), {}
        young = sorted((m for m, p in phones.items() if not p.kept and now - p.first < 30 * DAY), key=lambda m: phones[m].first)[-40:]
        for mac in young:
            p, known = phones[mac], could_be(mac, phones, as_usual)
            stays = known and p.lives_here and (p.here or now - p.last <= p.usual)
            if stays or known and now - p.first < SETTLED:                      # a visitor who left again does not count
                found[mac] = stays and now - p.first >= wait, known
        for mac, (ready, known) in found.items():                               # the one that came first chooses first
            # A name must not end up at the wrong phone. Without names it does not matter which of two is which.
            sure = not any(phones[m].kept for m in known) or len(known) == 1 and sum(known[0] in other for _, other in found.values()) == 1
            if ready and sure and _link(known[0], mac, "later", devices):
                return                                                          # one at a time: the next report looks again


def _devices(event, state, now):
    hosts = _hosts(event)
    devices = {d["mac"]: d for d in _all("DEV") if d.get("mac")}
    presence, meta = _get("PRESENCE"), _get("META")
    before, told = {h["mac"]: h for h in presence.get("hosts") or []}, as_int(presence.get("updated"))
    complete = as_int(event.get("sweeps")) > 0

    if not meta:
        meta = {"device": "META", "ts": 0, "learn_until": now + LEARN_FOR, "aps": state["aps"], "summary": "due"}
        _put(meta)
    cleared = as_int(_get("MUTE", DEVICES_CLEARED).get("since"))
    if cleared > as_int(meta.get("cleared")):     # "Clear all" in the app: get to know the network again, like on the first day
        again = {"cleared": cleared, "learn_until": now + LEARN_FOR, "summary": "due"}
        _change("META", 0, again)
        meta.update(again)
    learning = now < as_int(meta.get("learn_until"))
    listed_before = None
    lookups = 0

    # The router and the sensor itself are devices too; give them their role.
    if state["self"]["mac"]:
        hosts[state["self"]["mac"]] = {"mac": state["self"]["mac"], "ip": state["self"]["ip"], "s": 0}

    for mac, h in sorted(hosts.items(), key=lambda x: x[0] in devices):         # new ones first
        d = devices.get(mac)
        if mac in before:                                                       # when did it come? 0 = nobody knows
            h["came"] = as_int(before[mac].get("came"))
        else:
            h["came"] = now - h["j"] if "j" in h and told and now - h["j"] > told - 60 else 0
        role = "sensor" if mac == state["self"]["mac"] else "router" if h["ip"] and h["ip"] == state["gw"] else ""
        seen = now - h["s"]
        change = {k: h[k] for k in ("ip", *FACTS) if h.get(k) and h[k] != (d or {}).get(k)}
        if role and role != (d or {}).get("role"):
            change["role"] = role
        if not is_private(mac) and (d or {}).get("maker") is None:
            maker = MAKERS.get(mac[:8])
            if maker is None and MAKER_LOOKUP and lookups < 2 and now - as_int((d or {}).get("asked")) >= DAY:
                if lookups:
                    time.sleep(1.1)                                             # the service allows one question a second
                lookups += 1
                change["asked"] = now                                           # no answer? Then again tomorrow
                maker = _look_up_maker(mac)
            if maker is not None:
                change["maker"] = maker
        if d is None:
            if listed_before is None:
                listed_before = set(_get("DEVICELIST").get("devices") or [])
            change.update(mac=mac, first=seen, last=seen)
            if not learning and not role and mac not in listed_before:
                change["tell"] = 1                                              # mail about it, see below
        elif change or mac not in before or now - as_int(d.get("last")) >= 1800:
            change["last"] = seen
            if not d.get("first"):                                              # named in the app before it was ever seen
                change["first"] = seen
        if change and not is_kept(d or {}):
            nameless = is_private(mac) and not telling_name({**(d or {}), **change}) and not is_kept(devices.get(find_root(mac, devices), {}))
            change["ttl"] = now + (KEEP_NAMELESS if nameless else KEEP_UNNAMED)
        if change:
            change["hours"] = was_here((d or {}).get("hours"), seen)
            _change("DEV", mac_number(mac), change)
            devices[mac] = {**(d or {}), **change}
            for m in links(mac, devices)[1:]:                                   # and do not forget the entry it belongs to
                if as_int(devices[m].get("ttl"), DAY + as_int(change.get("ttl"))) < as_int(change.get("ttl")) - DAY:
                    _change("DEV", mac_number(m), {"ttl": change["ttl"]})
                    devices[m]["ttl"] = change["ttl"]

    if complete:
        for mac, h in before.items():                                           # who left? remember until when they were here
            if mac not in hosts and mac in devices:
                last = told - as_int(h.get("s"))
                gone = {"last": last, "hours": was_here(devices[mac].get("hours"), last)}
                _change("DEV", mac_number(mac), gone)
                devices[mac].update(gone)
        here = hosts
        _tell_apart(devices, hosts, before, now - told, learning)
    else:                                                                       # just restarted: the list is still filling up
        age = now - told
        old = {m: {**h, **{k: as_int(h[k]) + age for k in ("s", "j") if k in h}} for m, h in before.items()} if age < SILENT_FOR else {}
        here = {**old, **hosts}
    waiting = _join({m: d for m, d in devices.items() if m in here or d.get("last")}, here, now)
    _put({"device": "PRESENCE", "ts": 0, "updated": now, "hosts": [{k: h[k] for k in ("mac", "ip", "s", "j", "came") if k in h} for h in here.values()]})

    _tell(state, meta, devices, here, waiting, learning, now)


def _tell(state, meta, devices, here, waiting, learning, now):
    """The emails about devices and access points."""
    fresh, phones = [], phones_of(devices, here) if any(d.get("tell") for d in devices.values()) else {}
    for mac, d in devices.items():
        if d.get("tell") and mac not in waiting:
            name = lambda m: display_name(devices[m], devices) if m in devices else ""
            same = [m for m, o in devices.items() if m != mac and telling_name(d) and telling_name(o).lower() == telling_name(d).lower() and not o.get("role")]
            fresh.append(dict(d, was=name(mac_of(d["tell"])), maybe=name(next(iter(could_be(mac, phones)), "")), twin=name(next(iter(same), ""))))
    if fresh:                                     # several at once: still one email
        sent = _mail("unknown_device", {"devices": fresh}, now, ",".join(sorted(d["mac"] for d in fresh)))
        if sent != "failed":                      # failed: the mark stays, so the next report tries again
            for d in fresh:
                _save_alert("unknown_device", now if d["was"] else as_int(d.get("first")) or now,
                            {"mac": d["mac"], "who": display_name(d), "mail": sent, "was": d["was"], "maybe": d["maybe"]})
                _change("DEV", mac_number(d["mac"]), {}, remove=("tell",))

    known = set(meta.get("aps") or [])
    unknown = [a for a in state["aps"] if a not in known]
    if unknown:
        _change("META", 0, {"aps": (state["aps"] + [a for a in known if a not in state["aps"]])[:16]})
        if known and not learning:
            for a in unknown:
                if not any(same_box(a, k) for k in known):
                    _save_alert("new_ap", now, {"mac": a, "mail": _mail("new_ap", {"mac": a}, now, a)})

    if meta.get("summary") == "due" and not learning:
        list_ = [d for m, d in devices.items() if not d.get("role") and find_root(m, devices) == m and now - as_int(d.get("last")) < 2 * DAY]
        if not list_ or _mail("summary", {"devices": sorted(list_, key=lambda d: display_name(d).lower())}, now, "once") != "failed":
            _change("META", 0, {"summary": "sent"})


# ---------------------------------------------------------------------------
#  Entry
# ---------------------------------------------------------------------------
def _process(event):
    if not isinstance(event, dict):
        return {"status": "ignored"}
    now = int(time.time())
    kind = clean(event.get("event", "unknown"), 32)

    if kind == "device_list":                     # only the first program sends this
        _count_heartbeat()
        if TABLE_NAME:
            found = [m for m in map(mac_of, _list(event.get("devices"))) if m][:64]
            _put({"device": "DEVICELIST", "ts": 0, "devices": found, "count": len(found), "updated": now})
        return {"status": kind}

    if kind in REPORTS:
        _count_heartbeat()                        # first, so a problem below cannot look like "offline"
        if TABLE_NAME:
            try:
                _report(kind, event, now)
            except Exception as e:
                if not _refused(e):
                    raise
        return {"status": "report"}

    if kind not in ALERTS:
        print("Ignored:", kind)
        return {"status": "ignored"}
    print("Alert", json.dumps({k: clean(event.get(k, ""), 24) for k in ("event", "v", "mac", "count", "secs", "rssi", "router_rssi", "channel", "enc", "age")}))
    _alert(kind, event, now)
    return {"status": "alert"}


def _handle_http(event):
    """Function URL: check the token, then handle the JSON body."""
    expected = os.environ.get("INGEST_TOKEN", "")
    given = (event.get("headers") or {}).get("authorization", "")
    if not expected or not hmac.compare_digest(given.encode(), ("Bearer " + expected).encode()):
        return {"statusCode": 401, "body": "unauthorized"}
    try:
        raw = event.get("body") or "{}"
        if event.get("isBase64Encoded"):
            raw = base64.b64decode(raw).decode("utf-8", "replace")
        payload = json.loads(raw)
    except ValueError:
        return {"statusCode": 400, "body": "bad json"}
    try:
        _process(payload)
    except Exception as e:                        # the sensor keeps the message and sends it again
        print("ERROR", type(e).__name__, e)
        return {"statusCode": 500, "body": "server error"}
    return {"statusCode": 200, "body": "ok"}


def lambda_handler(event, context):
    if isinstance(event, dict) and ("requestContext" in event or "rawPath" in event):
        return _handle_http(event)
    return _process(event)
