"""
wids_common.py — used by both Lambdas.

  identify(device)     what is this device, how sure are we, and how do we know?
  explain(kind, facts) what does this alert mean, is it bad, and what to do now?

There are no AWS calls in here, so everything can be tested on a PC.
"""

import functools
import re
import time

# ---------------------------------------------------------------------------
#  Small helpers. Everything the sensor sends can contain text chosen by a
#  stranger's device, so it is cleaned and cut before it is stored or mailed.
# ---------------------------------------------------------------------------
_MAC = re.compile(r"^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$")


def clean(value, maxlen=64):
    """Text without control characters, at most `maxlen` long."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", "", str(value))[:maxlen].strip()


def as_int(value, default=0, low=-10**12, high=10**12):
    """A whole number between `low` and `high`, whatever came in."""
    try:
        return max(low, min(high, int(value)))
    except (TypeError, ValueError, OverflowError):
        return default


def mac_of(value):
    """'AA:BB:CC:DD:EE:FF', or '' when it is not a device address."""
    m = clean(value, 20).upper()
    return m if _MAC.match(m) else ""


def mac_number(mac):
    return int(mac.replace(":", ""), 16)


def is_private(mac):
    """Phones use a made-up address per WiFi. Those have 2, 6, A or E as second digit."""
    return bool(mac) and bool(int(mac[:2], 16) & 0x02)


def same_box(a, b):
    """Two addresses of one router: at most one of the six parts differs."""
    return bool(a) and bool(b) and a != b and sum(x != y for x, y in zip(a.split(":"), b.split(":"))) <= 1


def ago(seconds):
    s = max(0, int(seconds))
    if s < 90:
        return f"{s} seconds"
    if s < 5400:
        return f"{round(s / 60)} minutes"
    if s < 172800:
        h, m = s // 3600, (s % 3600) // 60
        return f"{h} hour{'s' if h > 1 else ''}" + (f" {m} min" if m and h < 10 else "")
    return f"{s // 86400} days"


def clock(ts, utc_offset=0.0):
    return time.strftime("%a %d %b, %H:%M", time.gmtime(ts + int(utc_offset * 3600)))


# ---------------------------------------------------------------------------
#  "Clear all" in the app leaves a note under MUTE in the table, next to your own
#  access points. Those are stored under their address, and a fake one can have the
#  address 00:00:00:00:00:01. So: only a note with a `mac` is an access point.
# ---------------------------------------------------------------------------
ALERTS_CLEARED, DEVICES_CLEARED = 1, 2

# ---------------------------------------------------------------------------
#  At which hours was a device connected? One bit per hour of the last week,
#  the lowest bit is the newest hour: {"h": hour number, "bits": "1f03"}
# ---------------------------------------------------------------------------
WEEK = 7 * 24                                     # hours


def _hours(history):
    history = history if isinstance(history, dict) else {}
    try:
        return as_int(history.get("h")), int(str(history.get("bits") or "0"), 16)
    except ValueError:
        return 0, 0


def _add(newest, bits, other, more):
    """Put two such lists together, whichever is newer."""
    if other > newest:
        newest, bits, other, more = other, more, newest, bits
    if newest - other < WEEK:
        bits |= more << (newest - other)
    return newest, bits & ((1 << WEEK) - 1)


def was_here(history, when):
    """The history with the hour of `when` added."""
    newest, bits = _add(*_hours(history), as_int(when) // 3600, 1)
    return {"h": newest, "bits": f"{bits:x}"}


def _together(histories):
    newest, bits = 0, 0
    for history in histories:
        newest, bits = _add(newest, bits, *_hours(history))
    return newest, bits


def hours_of(histories):
    """[newest hour, bits] of a device with several addresses."""
    newest, bits = _together(histories)
    return [newest, f"{bits:x}"]


def days_here(group):
    """On how many different days of its last week was it connected? group: its addresses"""
    newest, bits = _together(d.get("hours") for d in group)
    return len({(newest - k) // 24 for k in range(WEEK) if bits >> k & 1})


def longest_break(group):
    """For how many hours was it away, at most, between two visits of its last week?"""
    bits = _together(d.get("hours") for d in group)[1]
    return max(map(len, re.findall("0+", f"{bits:b}".strip("0"))), default=0)


# ---------------------------------------------------------------------------
#  Who made it? The first half of an address belongs to the manufacturer.
#  This table answers for common makers (every line checked against the public
#  registry, December 2026); the alert Lambda looks up the rest once and
#  remembers the answer.
# ---------------------------------------------------------------------------
MAKERS = {prefix: maker for maker, prefixes in {
    "Amazon": "44:65:0D 68:37:E9 74:C2:46 F0:27:2D",
    "Apple": (
        "00:23:DF 00:25:00 04:0C:CE 3C:15:C2 40:6C:8F 88:66:5A 8C:85:90 90:B0:ED A4:83:E7 AC:BC:32 D0:81:7A "
        "DC:A9:04 F0:18:98 F4:5C:89"),
    "AzureWave": "54:27:1E",
    "Dell": "18:03:73 34:17:EB B8:2A:72 F8:BC:12",
    "Espressif": "04:83:08 24:0A:C4 24:6F:28 30:AE:A4 3C:71:BF 84:CC:A8 8C:AA:B5 A4:CF:12 C4:4F:33 EC:FA:BC",
    "Google": "3C:5A:B4 54:60:09 94:EB:2C F4:F5:D8",
    "HP": "3C:D9:2B 70:5A:0F 9C:B6:54",
    "Huawei": "00:E0:FC 28:31:52 48:AD:08 4C:54:99 54:25:EA 60:3D:29 60:DE:44 80:B6:86 88:53:D4",
    "Intel": "00:24:D7 34:02:86 38:7A:0E 48:51:B7 60:6C:66 7C:B2:7D 94:65:9C A4:4E:31 E4:A4:71 F8:63:3F",
    "LG": "10:F9:6F A8:16:B2",
    "Lenovo": "8C:16:45",
    "Microsoft": "28:18:78 50:1A:C5 7C:1E:52",
    "OnePlus": "94:65:2D C0:EE:FB",
    "Raspberry Pi": "B8:27:EB DC:A6:32 E4:5F:01",
    "Samsung": "00:12:47 34:BE:00 5C:0A:5B 78:1F:DB 8C:77:12 B4:07:F9 C0:BD:D1 E8:50:8B",
    "Sony": "30:17:C8 78:84:3C",
    "Sony PlayStation": "04:F7:78",
    "TP-Link": "14:CC:20 50:C7:BF A0:F3:C1 EC:08:6B",
    "Wistron": "3C:97:0E",
    "Xiaomi": "28:6C:07 34:CE:00 50:8F:4C 64:09:80 68:AB:BC 78:11:DC 8C:BE:BE F0:B4:29",
}.items() for prefix in prefixes.split()}


def short_maker(name):
    """'HUAWEI TECHNOLOGIES CO.,LTD' -> 'Huawei'"""
    name = clean(name, 80)
    low = name.lower()
    for key, short in _SHORT:
        if key in low:
            return short
    name = re.sub(r"[,.]?\s*\b(co|ltd|inc|corp|corporation|corporate|company|limited|gmbh|llc|s\.?a|b\.?v|ag|technology|"
                  r"technologies|electronics|international|industrial|communications?|systems?|group|holdings?)\b\.?.*$",
                  "", name, flags=re.I).strip(" ,.-")
    return (name.title() if name.isupper() and len(name) > 4 else name)[:40]


_SHORT = [
    ("sony interactive", "Sony PlayStation"), ("sony mobile", "Sony Mobile"), ("sony", "Sony"),
    ("apple", "Apple"), ("samsung", "Samsung"), ("xiaomi", "Xiaomi"), ("huawei", "Huawei"), ("honor device", "Honor"),
    ("oppo", "Oppo"), ("vivo mobile", "Vivo"), ("oneplus", "OnePlus"), ("realme", "Realme"), ("motorola mobility", "Motorola"),
    ("google", "Google"), ("microsoft", "Microsoft"), ("nintendo", "Nintendo"), ("intel ", "Intel"), ("intel", "Intel"),
    ("azurewave", "AzureWave"), ("liteon", "Lite-On"), ("lite-on", "Lite-On"), ("wistron", "Wistron"), ("espressif", "Espressif"), ("tuya", "Tuya"),
    ("amazon", "Amazon"), ("roku", "Roku"), ("sonos", "Sonos"), ("lg electronics", "LG"), ("lg innotek", "LG Innotek"),
    ("tcl", "TCL"), ("hisense", "Hisense"), ("skyworth", "Skyworth"), ("tp-link", "TP-Link"), ("d-link", "D-Link"),
    ("hewlett", "HP"), ("hp inc", "HP"), ("dell", "Dell"), ("lenovo", "Lenovo"), ("lcfc", "Lenovo"), ("asustek", "Asus"),
    ("micro-star", "MSI"), ("giga-byte", "Gigabyte"), ("raspberry", "Raspberry Pi"), ("hon hai", "Foxconn"),
    ("canon", "Canon"), ("seiko epson", "Epson"), ("brother industries", "Brother"), ("hikvision", "Hikvision"),
    ("dahua", "Dahua"), ("ezviz", "Ezviz"), ("reolink", "Reolink"), ("ring llc", "Ring"), ("signify", "Philips Hue"),
    ("philips lighting", "Philips Hue"), ("shelly", "Shelly"), ("broadlink", "Broadlink"), ("realtek", "Realtek"),
]

# ---------------------------------------------------------------------------
#  What is it?
#
#  The strongest evidence comes first: what the device says about itself, then
#  who made it. `sure` is 2 when only one answer fits, 1 when it is very likely,
#  and 0 when nothing is known yet.
# ---------------------------------------------------------------------------
KINDS = {"phone": "Phone", "tablet": "Tablet", "computer": "Laptop or PC", "tv": "TV or TV box", "console": "Game console",
         "speaker": "Speaker", "printer": "Printer", "camera": "Camera", "gadget": "Smart home gadget", "watch": "Watch",
         "router": "Router or extender", "other": "Something else"}

_NAME_RULES = [
    (r"iphone", "phone", "iPhone"),
    (r"ipad", "tablet", "iPad"),
    (r"galaxy-?watch|\bsm-[rl]\d", "watch", "Samsung watch"),
    (r"apple-?watch|\bwatch", "watch", "Watch"),
    (r"macbook|\bimac|mac-?mini|mac-?studio|mac-?pro\b|\bmb[pa]\b", "computer", "Mac"),
    (r"apple-?tv", "tv", "Apple TV"),
    (r"homepod", "speaker", "HomePod"),
    (r"playstation|\bps[345]\b", "console", "PlayStation"),
    (r"xbox", "console", "Xbox"),
    (r"nintendo", "console", "Nintendo console"),
    (r"bravia", "tv", "Sony TV"),
    (r"lgwebos|webostv|\blg-?tv", "tv", "LG TV"),
    (r"samsung.*tv\b|\btv-samsung|tizen", "tv", "Samsung TV"),
    (r"roku|fire-?tv|firestick|\baft[a-z]{1,3}\b|chromecast|mi-?box|mi-?tv|android-?tv|google-?tv|smart-?tv|\btv\b", "tv", "TV or TV box"),
    (r"matebook|magicbook|galaxy-?book|redmibook", "computer", "Laptop"),
    (r"galaxy-?tab|\btab-?[as]\d|\bsm-[tx]\d", "tablet", "Samsung tablet"),
    (r"matepad|mediapad|\b(redmi|mi|xiaomi)-pad|oppo-pad", "tablet", "Android tablet"),
    (r"galaxy|\bsm-[a-z]\d|\b[saz]\d\d-(ultra|plus|fe|5g)", "phone", "Samsung phone"),
    (r"\bpixel", "phone", "Google Pixel phone"),
    (r"redmi|\bpoco\b|xiaomi|\bmi-?\d", "phone", "Xiaomi phone"),
    (r"huawei|honor", "phone", "Huawei or Honor phone"),
    (r"oneplus|\boppo\b|\breno\d|realme|\bvivo\b|infinix|tecno|nokia|motorola|\bmoto\b|nothing-?phone", "phone", "Android phone"),
    (r"desktop-|laptop|\bpc\b|-pc$|thinkpad|ideapad|latitude|inspiron|elitebook|pavilion|vivobook|zenbook|surface", "computer", "Windows computer"),
    (r"ubuntu|debian|raspberry|raspi", "computer", "Linux computer"),
    (r"epson|canon|brother|deskjet|laserjet|officejet|printer|\bhp[0-9a-f]{6}\b", "printer", "Printer"),
    (r"\becho\b|alexa|google-?home|nest-?(mini|audio|hub)|sonos", "speaker", "Smart speaker"),
    (r"\bcam(era)?\b|ipcam|doorbell|ezviz|tapo|hikvision|dahua|reolink", "camera", "Camera"),
    (r"\besp-|\besp32|\besp8266|espressif|tuya|tasmota|shelly|\bwled\b|sonoff|yeelink|broadlink|roborock|smart-?(plug|bulb|life)",
     "gadget", "Smart home gadget"),
    (r"\bandroid", "phone", "Android phone or tablet"),
]

# What a maker's products are, as far as the maker alone can tell.
_BY_MAKER = {
    "Sony PlayStation": (2, "console", "PlayStation", "it is made by Sony Interactive Entertainment, the PlayStation company"),
    "Nintendo": (2, "console", "Nintendo console", "Nintendo makes game consoles"),
    "Roku": (2, "tv", "Roku TV box", "Roku makes TV boxes and TVs"),
    "Sonos": (2, "speaker", "Sonos speaker", "Sonos makes speakers"),
    "Espressif": (2, "gadget", "Smart home gadget", "its WiFi chip is an Espressif chip, the kind built into smart plugs, lamps and hobby boards"),
    "Tuya": (2, "gadget", "Smart home gadget", "Tuya makes smart plugs, lamps and sensors"),
    "Shelly": (2, "gadget", "Smart home gadget", "Shelly makes smart switches"),
    "Broadlink": (2, "gadget", "Smart home gadget", "Broadlink makes smart remotes and plugs"),
    "Philips Hue": (2, "gadget", "Philips Hue", "it is made for smart lamps"),
    "Hikvision": (2, "camera", "Camera", "Hikvision makes cameras"), "Dahua": (2, "camera", "Camera", "Dahua makes cameras"),
    "Ezviz": (2, "camera", "Camera", "Ezviz makes cameras"), "Reolink": (2, "camera", "Camera", "Reolink makes cameras"),
    "Ring": (2, "camera", "Ring doorbell or camera", "Ring makes doorbells and cameras"),
    "Epson": (2, "printer", "Epson printer", "Epson makes printers"), "Canon": (2, "printer", "Canon printer", "Canon makes printers and cameras"),
    "Brother": (2, "printer", "Brother printer", "Brother makes printers"),
    "Intel": (1, "computer", "Laptop or PC", "its WiFi card is made by Intel, and those are built into laptops and PCs"),
    "AzureWave": (1, "computer", "Laptop or PC", "its WiFi card is made by AzureWave, which mostly supplies laptops"),
    "Lite-On": (1, "computer", "Laptop or PC", "its WiFi card is made by Lite-On, which mostly supplies laptops"),
    "Foxconn": (1, "computer", "Laptop or PC", "its WiFi card is made by Foxconn, which mostly supplies laptops"),
    "Wistron": (1, "computer", "Laptop or PC", "it is made by Wistron, which builds laptops for other brands"),
    "Dell": (1, "computer", "Dell computer", "it is made by Dell"), "Lenovo": (1, "computer", "Lenovo computer", "it is made by Lenovo"),
    "Asus": (1, "computer", "Asus computer", "it is made by Asus"), "MSI": (1, "computer", "MSI computer", "it is made by MSI"),
    "Gigabyte": (1, "computer", "PC", "its mainboard is made by Gigabyte"), "Microsoft": (1, "computer", "Microsoft computer or Xbox", "it is made by Microsoft"),
    "Raspberry Pi": (2, "computer", "Raspberry Pi", "it is made by Raspberry Pi"),
    "LG": (1, "tv", "LG TV", "it is made by LG, which stopped making phones"), "LG Innotek": (1, "tv", "LG TV", "its WiFi part is made by LG Innotek, which supplies LG TVs"),
    "TCL": (1, "tv", "TCL TV", "it is made by TCL"), "Hisense": (1, "tv", "Hisense TV", "it is made by Hisense"),
    "Skyworth": (1, "tv", "TV or TV box", "it is made by Skyworth"),
    "Amazon": (1, "speaker", "Amazon Echo or Fire TV", "it is made by Amazon"),
    "Apple": (1, "phone", "Apple device", "it is made by Apple"),
    "TP-Link": (1, "gadget", "TP-Link device", "it is made by TP-Link (extenders, plugs, cameras)"),
    "HP": (1, "computer", "HP computer or printer", "it is made by HP"),
    "Sony": (1, "tv", "Sony TV", "it is made by Sony"), "Sony Mobile": (1, "phone", "Sony phone", "it is made by Sony Mobile"),
}
for _b in ("Samsung", "Xiaomi", "Huawei", "Honor", "Oppo", "Vivo", "OnePlus", "Realme", "Motorola", "Google"):
    _BY_MAKER[_b] = (1, "phone", f"{_b} phone", f"it is made by {_b}")


def _answer(sure, kind, title, why):
    return {"sure": sure, "kind": kind, "title": title, "why": why}


# Not names: addresses, long numbers, "(2)" (nothing else is left of a name in Arabic letters, the sensor reads
# only Latin ones), and "SpZc-0A1B2C" (PlayStations and TVs say that; it belongs to an app, not to the device).
_NO_NAME = re.compile(r".*@.*|[0-9a-f-]{16,}|[\W\d_]*|spzc-[0-9a-f]{6}", re.I)


def own_name(d):
    """The name the device uses for itself, if it says one."""
    for key in ("mn", "dn", "wn"):
        name = clean(d.get(key, ""), 32)
        if not mac_of(name) and not _NO_NAME.fullmatch(name):
            return name
    return ""


def identify(d):
    """The best answer to "what is this?", always with the reason.

    `d` holds what the sensor collected: mac, maker, role and the short fields
    dn/dv/do (what it told the router), wn (Windows name), mt/mn/mm (services,
    name and model), us/ut (TVs and consoles). `kind` is set when the user chose
    a type; that beats everything.
    """
    mac, maker = d.get("mac", ""), clean(d.get("maker", ""), 40)
    text = lambda key: clean(d.get(key, ""), 64)
    low = lambda key: text(key).lower()

    if d.get("role") == "router":
        return _answer(2, "router", f"Your router ({maker})" if maker else "Your router", "it is the way out to the internet for all the others")
    if d.get("role") == "sensor":
        return _answer(2, "sensor", "This WIDS sensor", "it is the board that sends these reports")
    if d.get("kind") in KINDS:
        return _answer(2, d["kind"], KINDS[d["kind"]], "you said so")

    # 1. It says exactly what it is.
    model, services = text("mm"), set(filter(None, low("mt").split(",")))
    m = model.lower()
    if model:
        why = f'it says it is a "{model}"'
        for start, kind, title in (("iphone", "phone", "iPhone"), ("ipad", "tablet", "iPad"), ("appletv", "tv", "Apple TV"),
                                   ("audioaccessory", "speaker", "HomePod"), ("macbook", "computer", "MacBook"), ("imac", "computer", "iMac"),
                                   ("mac", "computer", "Mac"), ("watch", "watch", "Apple Watch")):
            if m.startswith(start):
                return _answer(2, kind, title, why)
        if re.search(r"google home|nest (mini|audio|hub)|home mini", m):
            return _answer(2, "speaker", model, why)
        if services & {"ipp", "printer"}:
            return _answer(2, "printer", model, why)
        if services & {"googlecast", "androidtvremote2", "airplay", "raop"}:
            return _answer(2, "tv", model, why)
    if "androidtvremote2" in services or "googlecast" in services:
        return _answer(2, "tv", "Android TV or Chromecast", "it offers to play videos from a phone")
    if services & {"ipp", "printer"}:
        return _answer(2, "printer", "Printer", "it offers to print")
    if "amzn-wplay" in services:
        return _answer(2, "tv", "Amazon Fire TV", "it offers Amazon's video service")

    server = low("us")
    for word, kind, title in (("webos", "tv", "LG TV"), ("samsung", "tv", "Samsung TV"), ("roku", "tv", "Roku TV box"),
                              ("bravia", "tv", "Sony TV"), ("sonos", "speaker", "Sonos speaker"), ("xbox", "console", "Xbox"),
                              ("playstation", "console", "PlayStation")):
        if word in server:
            return _answer(2, kind, title, f'it answers as "{text("us")}"')

    # 2. The name it gave to the router or the network.
    for key, how in (("mn", "it calls itself"), ("dn", "it told the router its name is"), ("wn", "its computer name is")):
        name = text(key)
        if not name:
            continue
        plain = re.sub(r"[\s_.]+", "-", name.lower())
        for rule, kind, title in _NAME_RULES:
            if re.search(rule, plain):
                return _answer(2, kind, title, f'{how} "{name}"')
    if low("ut") == "dial" or "airplay" in services:
        return _answer(1, "tv", "TV or TV box", "it offers to play videos from a phone")

    # 3. The system it runs.
    system, asks = low("dv"), text("do")
    if text("wn"):
        return _answer(2, "computer", "Windows computer", f'it answers with the Windows name "{text("wn")}"')
    if system.startswith("msft"):
        return _answer(2, "computer", "Windows computer", "it asked for its address the way Windows does")
    if system.startswith("android"):
        version = re.search(r"android-dhcp-(\d+)", system)
        brand = maker if _BY_MAKER.get(maker, (0, ""))[1] == "phone" and maker != "Apple" else "Android"
        return _answer(2, "phone", f"{brand} phone or tablet", f"it runs Android{' ' + version.group(1) if version else ''}")
    if asks.startswith("1,121,3,6,15") and ",119" in asks:
        return _answer(2, "phone", "iPhone, iPad or Mac", "it asked for its address the way Apple devices do")

    # 4. Who made it.
    if maker in _BY_MAKER and not is_private(mac):
        return _answer(*_BY_MAKER[maker])
    if is_private(mac):
        return _answer(1, "phone", "Phone or tablet", "it hides its real address, which phones do by themselves on every WiFi")
    if low("ut") == "renderer" or "raop" in services:
        return _answer(1, "speaker", "Speaker or TV", "it offers to play music")
    if system.startswith(("udhcp", "dhcpcd")):
        return _answer(1, "gadget", f"{maker} device" if maker else "Smart home gadget", "it runs the small system that TVs, cameras and gadgets use")
    if maker:
        return _answer(0, "other", f"{maker} device", f"it is made by {maker}, and it says nothing else about itself")
    return _answer(0, "other", "Not identified yet", "it says nothing about itself")


# Names that many devices have: what it is, or only its brand and model ("iPhone", "Watch", "Galaxy-S23-Ultra", "SM-R900").
_MODEL = r"([a-z]{0,2}\d+[a-z]{0,4}|(note|ultra|plus|pro|max|lite|fe|fold|flip|z|tab|watch|classic|edge|mini|neo|se|xl|reno|nova|magic|find|mate|gt|air)\d*)"
_COMMON_NAMES = re.compile(
    r"^(iphone|ipad|ipod|watch|apple[-_ ]?(watch|tv)|homepod|mac|macbook([-_ ](pro|air))?|phone|my[-_ ]?phone|tablet|mobile|laptop|pc|tv|"
    r"localhost|unknown|user|null|none|esp.{0,8}|android([-_ ].*)?|(cph|rmx)\d+|\W*|.{1,3}|"
    r"(samsung|galaxy|sm|pixel|redmi|poco|xiaomi|mi|oneplus|oppo|vivo|realme|honor|huawei|moto|motorola|nokia|infinix|tecno|nothing)"
    r"([-_ ]+" + _MODEL + r")*)$", re.I)


def telling_name(d):
    """A name that belongs to one device only ("Dads-Galaxy-S23", "DESKTOP-7QK2B1C"), or ''."""
    name = own_name(d)
    if re.match(r"^android-[0-9a-f]{12,16}$", name, re.I):      # older Androids: a number of their own
        return name
    return "" if _COMMON_NAMES.match(name) else name


def is_kept(d):
    """The user did something with it, so it is never forgotten automatically."""
    return bool(d.get("name") or d.get("kind"))


# ---------------------------------------------------------------------------
#  One phone, several addresses
#
#  A phone does not tell its real address. It makes one up for every WiFi name, so the
#  5 GHz name of a router is already the second one, and an iPhone can change it every two
#  weeks. A new address is therefore not always a new device.
# ---------------------------------------------------------------------------
BACK_WITHIN = 7 * 86400       # a phone can have been away this long before it comes back with another address


def links(mac, devices):
    """This address, the one it is joined to ("same device as"), and so on, up to the entry the app shows."""
    found = [mac]
    while len(found) < 8:
        target = mac_of((devices.get(found[-1]) or {}).get("same_as", ""))
        if target not in devices or target in found:
            break
        found.append(target)
    return found


def find_root(mac, devices):
    """The entry an address belongs to."""
    return links(mac, devices)[-1]


def groups_of(devices):
    """{address: [records]}: one entry per real device, with all its addresses."""
    groups = {}
    for mac, d in devices.items():
        groups.setdefault(find_root(mac, devices), []).append(d)
    return groups


def looks(d):
    """What a phone says about itself under every address, or None: a real address never changes, and some say too little."""
    if d.get("role") or not is_private(d.get("mac", "")):
        return None
    name = telling_name(d).lower()
    if name:
        return "name", name
    return ("like", *(clean(d.get(key, ""), 64) for key in ("dn", "dv", "do"))) if d.get("do") else None


def seen_together(one, two):
    """Two addresses that were here at the same time belong to two devices. The same mark is set when the user says so."""
    return one["mac"] in (two.get("apart") or ()) or two["mac"] in (one.get("apart") or ())


class Phone:
    """A device that can be recognised under another address, with all the addresses it had so far."""

    def __init__(self, group, here):
        self.group, self.looks = group, {looks(d) for d in group} - {None}
        self.here, self.kept = any(d["mac"] in here for d in group), any(map(is_kept, group))
        self.first, self.last = min(as_int(d.get("first")) for d in group), max(as_int(d.get("last")) for d in group)

    @functools.cached_property
    def lives_here(self):
        """Here on three days of a week, or it has a name. A visitor comes less often."""
        return self.kept or days_here(self.group) >= 3

    @functools.cached_property
    def usual(self):
        """So many seconds it can be away and still come back as always: twice its longest break, at least a day."""
        return max(86400, 7200 * longest_break(self.group))


def phones_of(devices, here):
    """{address: Phone}, one per entry"""
    phones = {root: Phone(group, here) for root, group in groups_of(devices).items()}
    return {root: p for root, p in phones.items() if p.looks}


def could_be(root, phones, as_usual=False):
    """The devices this one may be, back with a new address, the most likely one first: they look the same, left before it came,
    and were not seen since.

    as_usual: only those that would have been back about now anyway. A phone that is here every day comes back after hours, not
    after four days. Then visitors count too, but only when nobody who lives here fits."""
    me, found = phones.get(root), []
    for other, p in phones.items() if me else ():
        gap = me.first - p.last
        if (-60 <= gap <= BACK_WITHIN and not p.here and p is not me and me.looks & p.looks and not (as_usual and gap > p.usual)
                and not any(seen_together(x, y) for x in me.group for y in p.group)):
            found.append((not p.lives_here, gap, other))
    found.sort()
    return [other for visitor, _, other in found if not visitor] or [other for _, _, other in found if as_usual]


def display_name(d, devices=None):
    """What to call a device: your name for it, its own name, or what it is."""
    if devices:
        d = devices.get(find_root(d.get("mac", ""), devices), d)
    if d.get("name"):
        return clean(d["name"], 40)
    title = identify(d)["title"]
    own = own_name(d)
    if own and own.lower() not in title.lower():
        return own
    if d.get("role") in ("router", "sensor"):
        return title
    return f"{title} ({d.get('mac', '')[-5:]})"


# ---------------------------------------------------------------------------
#  What does this alert mean?
#
#  Every answer has the same parts: a name, what happened, is it bad, and what to
#  do. The email and the app both use it, so they never disagree.
# ---------------------------------------------------------------------------
TITLES = {
    "deauth_flood":   "Deauthentication flood",
    "disassoc_flood": "Disassociation flood",
    "evil_twin":      "Evil-twin access point",
    "new_ap":         "New access point",
    "unknown_device": "New device joined",
    "join_attempt":   "Unknown address asked to join",
    "sensor_back":    "The sensor is back online",
    "summary":        "These devices are on your WiFi",
    "test_trigger":   "Test alert",
}
_DETECTED = ("deauth_flood", "disassoc_flood", "evil_twin", "new_ap")      # "... detected" in the subject of the email

REAL_FLOOD = 100              # the first sensor program already called 20 messages an attack, and it counted repeats too

RESTARTS = {
    "power":      "The board had no power for a moment: a power cut, it was unplugged, or its reset button was pressed.",
    "weak_power": "The power supply was too weak for a moment, so the board restarted.",
    "crash":      "The program crashed and restarted itself.",
    "frozen":     "The program was stuck, and the watchdog restarted it.",
    "button":     "Somebody pressed the reset button.",
    "no_wifi":    "It could not reach the WiFi for 30 minutes, so it restarted itself.",
    "no_cloud":   "It could not reach the cloud any more, so it restarted itself.",
    "memory":     "It was running out of memory, so it restarted itself.",
}
_TROUBLE = {                                      # why an upload failed, as the sensor names it
    "memory":     "Its free memory was in pieces too small for an encrypted upload.",
    "address":    "The name lookup failed, so the router or the internet did not answer.",
    "connection": "The WiFi was there, but nothing answered behind it.",
    "encryption": "The encrypted connection could not be set up (error {}).",
    "answer":     "The cloud answered with error {}.",
    "http":       "The connection broke off during the upload (error {}).",
}


def trouble(why):
    """The reason of a failed upload in a sentence, or ''."""
    word, _, code = clean(why or "", 24).partition(" ")
    return _TROUBLE.get(word, "").format(code)


_RESTART_TIPS = {
    "power":      ["If there was no power cut: check that the plug and cable sit firmly, and that the USB port stays on at night (ports of a TV or PC often switch off)."],
    "weak_power": ["Use another USB cable and a phone charger with 1 A or more. This is the most common reason for a sensor that keeps dropping."],
    "crash":      ["Once is nothing to worry about. If it comes back, the app shows the crash record; that is what is needed to repair the program."],
    "frozen":     ["Once is nothing to worry about. If it comes back, the app shows what it was busy with; that is what is needed to repair the program."],
    "no_wifi":    ["If your own devices were offline too, it was the router or the internet, not the sensor.", "If only the sensor was: move it closer to the router."],
    "no_cloud":   ["If your internet was down too, that was the reason. Otherwise check in the app whether it keeps happening."],
}


def sent_by_router(f):
    """Is this flood about as strong as the router's own signal? Then the router most likely sent it itself: it does that when it restarts or updates."""
    mine, theirs = as_int(f.get("router_rssi")), as_int(f.get("rssi"))
    return bool(mine and theirs) and abs(mine - theirs) < 12


def _signal(rssi):
    r = as_int(rssi)
    if r == 0:
        return ""
    near = "very close" if r >= -50 else "nearby" if r >= -67 else "some walls away" if r >= -80 else "far away"
    return f"{r} dBm ({near})"


def explain(kind, f):
    """{'title', 'what', 'bad', 'do', 'level'}; level is 'act', 'look' or 'fine'."""
    title, level = TITLES.get(kind, "WIDS message"), "look"
    who, mac = clean(f.get("who", ""), 60), mac_of(f.get("mac", ""))
    what, bad, do = [], "", []

    if kind in ("deauth_flood", "disassoc_flood"):
        own = sent_by_router(f)
        level = "fine" if own else "act"
        what.append(f'The sensor heard {as_int(f.get("count"))} "you are disconnected" messages in your router\'s name'
                    + (f' within {as_int(f.get("secs"))} seconds' if as_int(f.get("secs")) else "") + ". Normal is 0 to 5.")
        if who or f.get("target"):
            what.append(f"They were aimed at one device: {who}." if who else "They were aimed at all your devices.")
        mine, theirs = as_int(f.get("router_rssi")), as_int(f.get("rssi"))
        protect = "If your router offers WPA3, \"WPA2/WPA3\" or \"Protected Management Frames\", switch it on. Devices then ignore fake messages like these."
        if own:
            what.append("They arrived about as strong as your router's own signal, so your router most likely sent them itself. "
                        "Routers do that when they restart, install an update or reset their WiFi.")
            bad = ("Most likely not" + (", so you got no email about it" if f.get("mail") == "none" else "") + ". The signal strength is a good hint, but no proof: "
                   "somebody whose signal arrives about as strong would look the same.")
            do = ["Does your WiFi work normally? Then there is nothing to do.",
                  "Does it keep dropping although the router is not restarting? Then it can be an attack after all. " + protect,
                  "Keep the sensor close to the router, one to five metres away. Then hardly anybody else can arrive as strong."]
        else:
            if mine and theirs:
                what.append(f"They arrived much {'weaker' if theirs < mine else 'stronger'} than your router's own signal ({theirs} against {mine} dBm), "
                            "so they most likely came from another machine that pretends to be your router.")
            else:
                what.append("There is no signal strength to compare with your router's, so it can also have been the router itself, for example while restarting.")
            bad = ("It can be. Phones and laptops obey these messages and drop off the WiFi. People do it to annoy you, "
                   "or as the first step of guessing a WiFi password. It does not mean that anybody is inside your network.")
            do = ["Does your WiFi work normally right now? Then nothing is urgent.",
                  "Does it keep dropping? Restart the router, and use a cable or the 5 GHz WiFi for important things.",
                  protect,
                  "Use a WiFi password of at least 12 characters. Then guessing it takes too long."]
    elif kind == "evil_twin":
        lock = clean(f.get("enc", ""), 12)
        what.append(f"An access point the sensor does not know sends out your WiFi name. Address {mac}, channel {as_int(f.get('channel'))}, signal {_signal(f.get('rssi')) or 'unknown'}.")
        if f.get("same_box"):
            level = "fine"
            what.append("Its address is almost the same as your router's, so it is most likely the router itself: many routers send out more than one WiFi.")
        if lock == "OPEN":
            level = "act"
            what.append("It has no password. Yours has one. That is what a fake copy looks like.")
        elif lock:
            what.append(f"It is protected with {lock}, like a normal network.")
        bad = ("Only if it is not yours. Phones can join a fake copy by mistake, and its owner can then watch what they do. "
               "A WiFi extender, a mesh box or a second router of your own looks exactly the same.")
        do = ["Did you add an extender, a mesh box or a new router? Then open the app, tap this alert and choose \"This is mine\".",
              "If not: do not connect to a WiFi with your name that has no lock sign, and never type your WiFi password into a web page that pops up.",
              "The signal helps to find it: about -40 dBm is the same room, -80 dBm is a neighbour."]
    elif kind == "new_ap":
        what.append(f"The sensor is now connected through an access point it never used before: {mac}. It accepted your WiFi password, so whoever set it up knows the password.")
        bad = "Not if you changed something: a new router, an extender or a mesh box. Otherwise somebody who knows your password has built a copy of your WiFi."
        do = ["New router or extender? Then everything is fine, and nothing needs to be done.", "Otherwise change the WiFi password on your router."]
    elif kind == "unknown_device":
        found = f.get("devices") or []
        if len(found) > 1:
            title = f"{len(found)} new devices joined"
        what.append("A device that was never on your network before connected:" if len(found) < 2 else "Devices that were never on your network before connected:")
        private = False
        for d in found:
            a = identify(d)
            private = private or is_private(d.get("mac", ""))
            what.append(f"  {display_name(d)}\n    What it is : {a['title']}{'' if a['sure'] == 2 else ' (probably)' if a['sure'] else ''}\n"
                        f"    How I know : {a['why']}\n    Address    : {d.get('mac', '')}" + (f"\n    IP         : {d.get('ip')}" if d.get("ip") else "")
                        + (f"\n    Perhaps    : {clean(d['maybe'], 60)}, back with a new address" if d.get("maybe") else ""))
            if d.get("was"):
                what.append(f"At first it was taken for {clean(d['was'], 60)}, because it looks the same and appeared just when that one fell silent. "
                            "Now both are connected at the same time, so they are two devices.")
        bad = "Not by itself. It knows your WiFi password, so it is usually a visitor, a new purchase, or a phone that changed its address."
        do = ["You know it? Open the app, tap it and give it a name. You will not be asked about it again.",
              "Nobody at home knows it? Change the WiFi password on your router. Then only devices that get the new one from you can connect. "
              "The sensor needs the new password too."]
        twin = next((d for d in found if d.get("twin") and not is_private(d.get("mac", ""))), None)
        if twin:
            known = "" if twin["twin"].lower() == own_name(twin).lower() else f', "{twin["twin"]}"'
            do.append(f'"{own_name(twin)}" is also the name of another device on your list{known}. Is it the same computer, once on cable and once on WiFi? '
                      'Then tap the new entry and choose "Same device as".')
        if private:
            do.append("Is it one of your own phones, back with a new address? Phones change it by themselves. Tap it and choose \"Same device as\", "
                      "and both stay one entry." + (" If you do nothing, the app usually joins them by itself after a few days." if any(d.get("maybe") for d in found) else ""))
    elif kind == "join_attempt":
        level = "fine"
        what.append(f"The address {mac} asked your router to let it in. The old sensor program could not see whether the router said yes.")
        bad = "Probably not. Neighbours' phones do this by mistake, and your own phones look new when they change their address."
        do = ["Look at \"Devices\" in the app. Only the green ones are really on your network.",
              "Nothing else. The new sensor program only reports devices that really got in."]
    elif kind == "sensor_back":
        level = "fine"
        boot, step, ran = f.get("boot", ""), clean(f.get("step", ""), 12), as_int(f.get("ran"))
        what.append(f"The sensor was silent for {ago(as_int(f.get('gap')))}, and is watching again now.")
        if boot:
            what.append(("Reason: " + RESTARTS.get(boot, "The board restarted.") + (f" It had been running for {ago(ran)}." if ran else "")
                        + (f' It was busy with "{step}".' if step and boot in ("crash", "frozen") else "")
                        + (" " + trouble(f.get("why")) if boot == "no_cloud" else "")).rstrip())
            do = list(_RESTART_TIPS.get(boot, []))
        else:
            what.append("Reason: the board itself kept running, so the WiFi or the internet was away.")
            do = ["If your own devices were offline too, it was the internet connection. There is nothing to repair on the sensor."]
        bad = "No, but nothing was watched during that time."
        do.append("Nothing else to do: it reconnects by itself.")
    elif kind == "summary":
        level = "fine"
        found = f.get("devices") or []
        what.append(f"The sensor got to know your network and found {len(found)} device{'s' if len(found) != 1 else ''}:")
        names = [display_name(d) for d in found]
        for d, name in zip(found, names):
            a = identify(d)
            end = f" ({d.get('mac', '')[-5:]})" if names.count(name) > 1 else ""      # two with one name: add the end of the address
            what.append(f"  {name}{end}: {a['title']}, because {a['why']}")
        bad = "No. You get this list once, one day after the start or after \"Clear all\" in the app. From now on you get an email when a device appears that is not on it."
        do = ["Open the app and give each device a name, for example \"Dad's phone\".",
              "Not sure which one is which? Tap it in the app: you see at which hours it was connected. A phone that appears when somebody comes home is probably theirs."]
    elif kind == "test_trigger":
        level = "fine"
        what.append("You sent this test from the sensor (the letter t in the serial monitor). It arrived, so alerts reach you.")
        bad, do = "No.", ["Nothing."]
    return {"title": title, "what": what, "bad": bad, "do": do, "level": level}


def mail(kind, f, when="", link=""):
    """(subject, text) for an email. The subject stays plain ASCII, the safe choice for SNS."""
    e = explain(kind, f)
    detail = ""
    if kind == "unknown_device" and len(f.get("devices") or []) == 1:
        detail = ": " + display_name(f["devices"][0])
    subject = ("[WIDS] " + e["title"] + (" detected" if kind in _DETECTED else "") + (detail if detail.isascii() else ""))[:99]
    lines = ["WHAT HAPPENED" + (f" ({when})" if when else "")] + e["what"] + ["", "IS IT BAD?", e["bad"], "", "WHAT TO DO"]
    lines += [f"{i}. {step}" for i, step in enumerate(e["do"], 1)]
    if f.get("note"):
        lines += ["", f["note"]]
    lines += ["", "Open the app: " + link if link else "Open the WIDS app for the details."]
    return subject, "\n".join(lines)
