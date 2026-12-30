"""
WIDS dashboard — AWS Lambda behind a Function URL (free: no API Gateway, no hosting).

  GET  /                       the web page (webapp/index.html, packed next to this file)
  GET  /?data=1                everything the page shows, as JSON
  GET  /?data=1&since=<time>   the same, but short when nothing changed since then
  POST /                       a change made by the user, as JSON:
         {"do": "save",   "mac": ..., "name": ..., "kind": ..., "same_as": ...}
         {"do": "forget", "mac": ...}
         {"do": "mine",   "mac": ..., "mine": true}      an access point that belongs to you
         {"do": "clear",  "what": "alerts"}
         {"do": "clear",  "what": "devices", "keep": true}      true: keep the ones with a name

The page itself holds nothing secret. The data and every change need the token in the
header x-wids-token. Another website cannot send that header, so it cannot make changes
in your name either.

Environment:  DASH_TOKEN     required, a long random passphrase you choose
              TABLE_NAME     (WidsAlerts)
              DEVICE_NAME    (WIDS_ESP32)
Permissions:  dashboard-policy.json: it may read the table, and only change the entries
              "DEV" (devices) and "MUTE" (your own access points, and when you cleared a list).
              It cannot change or delete an alert.   Timeout: 15 seconds.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import time
from decimal import Decimal
from pathlib import Path

import boto3
from boto3.dynamodb.conditions import Key

from wids_common import (ALERTS_CLEARED, DEVICES_CLEARED, KINDS, MAKERS, REAL_FLOOD, RESTARTS, TITLES, as_int, clean, could_be, display_name, explain,
                         find_root, groups_of, hours_of, identify, is_kept, is_private, mac_number, mac_of, own_name, phones_of, seen_together,
                         sent_by_router, telling_name, trouble)

ddb = boto3.resource("dynamodb")
TABLE_NAME = os.environ.get("TABLE_NAME", "WidsAlerts")
DEVICE_NAME = os.environ.get("DEVICE_NAME", "WIDS_ESP32")
TOKEN = os.environ.get("DASH_TOKEN", "")

DAY = 86400
ONLINE_FOR = 16 * 60          # the sensor reports every 5 minutes: three missed reports = offline
ONLINE_FOR_OLD = 65 * 60      # the first program: every 30 minutes
MAX_ALERTS = 100
FLOODS = ("deauth_flood", "disassoc_flood")
ONLY_BY_MAIL = ("sensor_back", "summary")


# ---------------------------------------------------------------------------
#  Table
# ---------------------------------------------------------------------------
def _table():
    return ddb.Table(TABLE_NAME)


def _get(key, number=0):
    return _table().get_item(Key={"device": key, "ts": number}).get("Item") or {}


def _all(key, fresh=False):
    items, start = [], {}
    while True:
        page = _table().query(KeyConditionExpression=Key("device").eq(key), ConsistentRead=fresh, **start)
        items += page.get("Items", [])
        if not page.get("LastEvaluatedKey"):
            return items
        start = {"ExclusiveStartKey": page["LastEvaluatedKey"]}


# ---------------------------------------------------------------------------
#  What the page shows
# ---------------------------------------------------------------------------
def _online(state, now):
    seen = as_int(state.get("updated"))
    return bool(seen) and now - seen < (ONLINE_FOR if as_int(state.get("v")) >= 2 else ONLINE_FOR_OLD)


def _maybe(d, phones, names):
    """Another entry that may be the same device. The user can say so with one tap."""
    if d.get("role") or d.get("linked") == "no" or is_kept(d):
        return None
    known = could_be(d["mac"], phones)
    if known:                                     # a phone, back with a new address
        return {"mac": known[0], "how": "moved"}
    for root, other in names.get(telling_name(d).lower(), ()):         # a computer on cable and WiFi
        if root != d["mac"] and not seen_together(d, other):
            return {"mac": root, "how": "name"}
    return None


def _devices(records, presence, now):
    """One entry per real device: linked addresses are shown as one."""
    here = {h["mac"]: h for h in presence.get("hosts") or []}
    told = as_int(presence.get("updated"))
    groups, phones, names, out = groups_of(records), phones_of(records, here), {}, []
    for root, group in groups.items():
        for r in group:
            if telling_name(r) and not r.get("role"):
                names.setdefault(telling_name(r).lower(), []).append((root, r))
    for root, group in groups.items():
        d = records[root]
        members = sorted(group, key=lambda r: (r["mac"] in here, as_int(r.get("last"))), reverse=True)
        best = max([d] + members, key=lambda r: identify(r)["sure"])
        what = identify({**best, "role": d.get("role") or best.get("role", ""), "kind": d.get("kind", "")})
        present = [m["mac"] for m in members if m["mac"] in here]
        heard = min((as_int(here[m].get("s")) for m in present), default=0)
        joined = max((told - as_int(here[m]["j"]) for m in present if "j" in here[m]), default=0)
        own = next((n for n in map(own_name, [d] + members) if n), "")
        shown = clean(d.get("name", ""), 40) or ("" if d.get("role") or own.lower() in what["title"].lower() else own) or what["title"]
        out.append({
            "mac": root, "name": clean(d.get("name", ""), 40), "shown": shown, "own": own, "role": what["kind"] if d.get("role") else "",
            "kind": what["kind"], "chosen": d.get("kind", ""), "title": what["title"], "sure": what["sure"], "why": what["why"],
            "here": bool(present), "quiet": heard, "joined": joined, "hours": hours_of(r.get("hours") for r in members),
            "first": min((as_int(r["first"]) for r in members if r.get("first")), default=0),
            "last": told - heard if present else max(as_int(r.get("last")) for r in members),
            "maybe": _maybe(d, phones, names),
            "addresses": [{"mac": r["mac"], "ip": clean(here.get(r["mac"], r).get("ip", ""), 15), "here": r["mac"] in here, "private": is_private(r["mac"]),
                           "maker": clean(r.get("maker", ""), 40), "auto": r["mac"] != root and r.get("linked") in ("auto", "later")} for r in members],
        })
    names = [d["shown"] for d in out]
    for d in out:
        if not d["name"] and names.count(d["shown"]) > 1:
            d["shown"] += f" ({d['mac'][-5:]})"   # two that look the same: add the end of the address
    out.sort(key=lambda d: (-d["joined"] if now - d["joined"] < 900 else 0, d["shown"].lower()))
    return out


def _alerts(items, state, records, mine, cleared):
    """Newest first, explained; the same thing within a day is one entry with a count."""
    ours = {a for a in list(state.get("aps") or []) + [state.get("home", "")] if a}
    out, open_groups = [], {}
    for i in items:
        kind, mac, ts = clean(i.get("event", ""), 20), mac_of(i.get("mac", "")), as_int(i.get("ts"))
        if kind not in TITLES or kind in ONLY_BY_MAIL or as_int(i.get("saved") or ts) <= cleared:
            continue
        # The first sensor program was too nervous, so its records are judged again.
        if kind in FLOODS and not as_int(i.get("secs")) and (as_int(i.get("count")) < REAL_FLOOD or ours and mac not in ours):
            continue
        if kind == "unknown_device" and "mail" not in i:
            kind = "join_attempt"
        facts = dict(i)
        if kind == "unknown_device":
            facts["devices"] = [{**(records.get(mac) or {"mac": mac, "name": i.get("who", "")}), "was": i.get("was", ""), "maybe": i.get("maybe", "")}]
        text = explain(kind, facts)
        same = (kind, mac, text["level"])         # the level too: a router that restarts must not cover an attack
        group = open_groups.get(same)
        if group and group["first"] - ts < DAY:
            group["n"] += 1
            group["first"] = ts
            continue
        entry = {"event": kind, "ts": ts, "first": ts, "n": 1, "mac": mac, "title": text["title"], "what": text["what"], "bad": text["bad"],
                 "do": text["do"], "level": text["level"], "failed": i.get("mail") == "failed"}
        line = [mac, MAKERS.get(mac[:8], "")]     # the second line of its card
        if kind in FLOODS and sent_by_router(i):
            line = ["most likely your router itself"]
        elif kind in FLOODS:
            line = ["aimed at " + clean(i["who"], 60) if i.get("who") else "aimed at all your devices" if i.get("target") else mac]
        elif kind == "test_trigger":
            line = ["you sent it, and it arrived"]
        elif kind == "unknown_device" and mac in records:
            entry["device"] = find_root(mac, records)
            who, what = display_name(records[mac], records), identify(records[mac])["title"]
            line = [who, "" if what in who else what]
        elif kind == "unknown_device":            # cleared from the list since then
            line = [clean(i.get("who", ""), 60) or mac]
        elif kind == "evil_twin":
            entry["mine"] = mac in mine
            if entry["mine"]:
                entry["level"], line = "fine", ["you said it is yours"]
        if as_int(i.get("rssi")) and kind != "test_trigger":
            line.append(f"{as_int(i['rssi'])} dBm")
        entry["line"] = " · ".join(filter(None, line))
        open_groups[same] = entry
        out.append(entry)
    return out


def _sensor(state):
    """How the sensor is doing."""
    if as_int(state.get("v")) < 2:
        return {"v": 1}
    out = {k: as_int(state.get(k)) for k in ("v", "up", "rssi", "channel", "restarts", "rejoins", "offwifi", "fails", "heap", "block", "safe", "missed")}
    out["trouble"] = trouble(state.get("why"))
    out["starts"] = [{"at": as_int(s.get("at")), "ran": as_int(s.get("ran")), "step": clean(s.get("step", ""), 12),
                      "why": (RESTARTS.get(s.get("boot", ""), "The board restarted.") + (" " + trouble(s.get("why")) if s.get("boot") == "no_cloud" else "")).rstrip(),
                      "crash": {k: clean(v, 160) for k, v in (s.get("crash") or {}).items()}} for s in state.get("starts") or []]
    return out


def _view(fresh=False):
    now, state, presence = int(time.time()), _get("LASTSEEN"), _get("PRESENCE")
    records = {d["mac"]: {"maker": MAKERS.get(d["mac"][:8], ""), **d} for d in _all("DEV", fresh) if d.get("mac")}
    notes = _all("MUTE", fresh)
    mine = {d["mac"] for d in notes if d.get("mac")}
    cleared = {as_int(d["ts"]): as_int(d.get("since")) for d in notes if not d.get("mac")}
    items = _table().query(KeyConditionExpression=Key("device").eq(DEVICE_NAME), ScanIndexForward=False, Limit=MAX_ALERTS).get("Items", [])
    learning = max(as_int(_get("META").get("learn_until")), cleared.get(DEVICES_CLEARED, 0) + DAY)
    return {
        "now": now, "stamp": as_int(state.get("updated")), "lastSeen": as_int(state.get("updated")), "online": _online(state, now),
        "sensor": _sensor(state), "devices": _devices(records, presence, now), "learning": learning if learning > now else 0,
        "alerts": _alerts(items, state, records, mine, cleared.get(ALERTS_CLEARED, 0)), "kinds": KINDS,
    }


# ---------------------------------------------------------------------------
#  Changes made by the user
# ---------------------------------------------------------------------------
class Wrong(Exception):
    """The request makes no sense; the text is shown to the user."""


def _update(mac, values, remove):
    names, vals = {"#mac": "mac"}, {":mac": mac}
    sets = ["#mac = :mac"]
    for i, (field, value) in enumerate(values.items()):
        names[f"#f{i}"], vals[f":v{i}"] = field, value
        sets.append(f"#f{i} = :v{i}")
    for i, field in enumerate(remove):
        names[f"#r{i}"] = field
    expression = "SET " + ", ".join(sets) + (" REMOVE " + ", ".join(f"#r{i}" for i in range(len(remove))) if remove else "")
    _table().update_item(Key={"device": "DEV", "ts": mac_number(mac)}, UpdateExpression=expression, ExpressionAttributeNames=names,
                         ExpressionAttributeValues=vals)


def _save(mac, body):
    records = {d["mac"]: d for d in _all("DEV", True) if d.get("mac")}
    values, remove = {}, []
    if "name" in body:
        name = clean(body["name"], 40)
        taken = [m for m, d in records.items() if name and d.get("name", "").lower() == name.lower() and find_root(m, records) != find_root(mac, records)]
        if taken:
            raise Wrong(f'Another device is already called "{name}". Is it the same one? Then choose it at "Same device as".')
        values.update(name=name) if name else remove.append("name")
    if "kind" in body:
        kind = clean(body["kind"], 12)
        if kind and kind not in KINDS:
            raise Wrong("This type does not exist.")
        values.update(kind=kind) if kind else remove.append("kind")
    if "same_as" in body:
        target = mac_of(body["same_as"])
        if target:
            root = find_root(target, records)
            if root not in records:
                raise Wrong("The other device does not exist any more.")
            if root == mac:
                raise Wrong("These two are already the same device.")
            if records.get(mac, {}).get("role") or records[root].get("role"):
                raise Wrong("The router and the sensor cannot be another device.")
            values.update(same_as=root, linked="user")
            remove += [f for f in ("name", "kind") if f not in remove]
            values = {k: v for k, v in values.items() if k not in ("name", "kind")}
        else:                                     # "Not the same": two devices for sure, so they are never joined by themselves again
            root = find_root(mac, records)
            if root != mac:
                apart = lambda one, two: [*(records[one].get("apart") or []), two][-20:]
                _update(root, {"apart": apart(root, mac)}, [])
                values["apart"] = apart(mac, root)
            remove += ["same_as", "linked"]
    if not values and not remove:
        raise Wrong("Nothing to save.")
    if values.keys() & {"name", "kind"}:
        remove += ["ttl", "tell"]                 # a device you named is never forgotten, and an email about it is no news any more
    _update(mac, values, remove)


def _forget(mac):
    """Remove a device with all its addresses. If it connects again, it counts as new."""
    records = {d["mac"]: d for d in _all("DEV", True) if d.get("mac")}
    for m in [m for m in records if find_root(m, records) == mac]:
        _table().delete_item(Key={"device": "DEV", "ts": mac_number(m)})


def _clear(what, keep):
    """The "Clear all" buttons."""
    note = {"alerts": ALERTS_CLEARED, "devices": DEVICES_CLEARED}.get(what if isinstance(what, str) else "")
    if not note:
        raise Wrong("Not understood.")
    # Alerts: this function may not delete them, so older ones are hidden from now on; the table deletes them after 90 days.
    # Devices: the alert handler sees the note and gives the network a new first day, so nobody gets an email per device.
    _table().put_item(Item={"device": "MUTE", "ts": note, "since": int(time.time())})
    if what == "alerts":
        return
    here = {h["mac"] for h in _get("PRESENCE").get("hosts") or []}
    records = {d["mac"]: d for d in _all("DEV", True) if d.get("mac")}
    for mac, d in records.items():
        if d.get("role") or keep and is_kept(records[find_root(mac, records)]):
            continue
        if mac in here:                           # connected right now: it stays, without anything the user ever set
            old = [f for f in ("name", "kind", "same_as", "linked", "apart", "tell") if f in d]
            if old:
                _update(mac, {}, old)
        else:
            _table().delete_item(Key={"device": "DEV", "ts": mac_number(mac)})


def _change(body):
    if not isinstance(body, dict):
        raise Wrong("Not understood.")
    mac, do = mac_of(body.get("mac", "")), body.get("do")
    if do == "clear":
        return _clear(body.get("what"), body.get("keep") is True)
    if not mac:
        raise Wrong("This is not a device address.")
    if do == "save":
        _save(mac, body)
    elif do == "forget":
        _forget(mac)
    elif do == "mine":
        key = {"device": "MUTE", "ts": mac_number(mac)}
        if key["ts"] in (ALERTS_CLEARED, DEVICES_CLEARED):
            raise Wrong("No real access point has this address, so it cannot be yours.")
        if body.get("mine") is True:
            _table().put_item(Item={**key, "mac": mac, "since": int(time.time())})
        else:
            _table().delete_item(Key=key)
    else:
        raise Wrong("Not understood.")


# ---------------------------------------------------------------------------
#  Web
# ---------------------------------------------------------------------------
def _load_page():
    """The page, and the only script a browser may run in it (its fingerprint)."""
    path = Path(__file__).with_name("index.html")
    if not path.exists():
        return ("<!doctype html><title>WIDS</title><p>index.html is missing. Upload the zip made by tools/build_lambda_zips.py, "
                "not only the Python file.</p>"), ""
    page = path.read_text(encoding="utf-8")
    scripts = re.findall(r"<script>(.*?)</script>", page, re.S)
    return page, " ".join("'sha256-" + base64.b64encode(hashlib.sha256(s.encode()).digest()).decode() + "'" for s in scripts)


PAGE, SCRIPTS = _load_page()
PAGE_HEADERS = {
    "content-security-policy": f"default-src 'none'; script-src {SCRIPTS or chr(39) + 'none' + chr(39)}; style-src 'unsafe-inline'; img-src data:; "
                               "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff", "referrer-policy": "no-referrer",
}


def _plain(o):
    if isinstance(o, Decimal):
        return int(o) if o % 1 == 0 else float(o)
    raise TypeError


def _json(status, data):
    return {"statusCode": status, "headers": {"content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff"},
            "body": json.dumps(data, default=_plain)}


def _allowed(event):
    given = (event.get("headers") or {}).get("x-wids-token", "")
    return bool(TOKEN) and hmac.compare_digest(given.encode(), TOKEN.encode())


def lambda_handler(event, context):
    query = event.get("queryStringParameters") or {}
    method = ((event.get("requestContext") or {}).get("http") or {}).get("method", "GET")
    if method != "POST" and query.get("data") != "1":
        return {"statusCode": 200, "headers": {"content-type": "text/html; charset=utf-8", "cache-control": "no-store", **PAGE_HEADERS}, "body": PAGE}
    if not _allowed(event):
        return _json(401, {"error": "unauthorized"})
    try:
        if method == "POST":
            raw = event.get("body") or ""
            if event.get("isBase64Encoded"):
                raw = base64.b64decode(raw).decode("utf-8", "replace")
            if len(raw) > 4000:
                raise Wrong("Too long.")
            try:
                body = json.loads(raw)
            except ValueError:
                raise Wrong("Not understood.")
            _change(body)
            return _json(200, _view(fresh=True))
        if query.get("since"):                    # the usual question: anything new? One small read.
            state = _get("LASTSEEN")
            if as_int(state.get("updated")) == as_int(query["since"], -1):
                now = int(time.time())
                return _json(200, {"same": True, "now": now, "lastSeen": as_int(state.get("updated")), "online": _online(state, now)})
        return _json(200, _view())
    except Wrong as e:
        return _json(400, {"error": str(e)})
    except Exception as e:
        print("ERROR", type(e).__name__, e)
        if "AccessDenied" in str(e):
            print("PERMISSION MISSING: paste cloud/lambda-dashboard/dashboard-policy.json into the role's policy.")
            return _json(500, {"error": "AWS refused this. The dashboard's role still has the old permissions: paste dashboard-policy.json into it."})
        return _json(500, {"error": "Something went wrong in the cloud. The details are in the CloudWatch log."})
