# 🧭 WIDS — Step-by-Step Build Guide

This guide grows as we complete each milestone. Each milestone is a stopping point that **works on its
own** — don't move on until its "✅ Done when" check passes.

**Project region:** EU (Frankfurt) / `eu-central-1` — *except* the billing alarm, which must live in
`us-east-1` (see M0).

---

## M0 — AWS cost safety nets  ✅

Full guide: **[COST-SAFETY.md](COST-SAFETY.md)**.
✅ Done when: Zero-spend budget active (global), billing alarm verified (in `us-east-1`), Free Tier
alerts on, root MFA on, IAM admin user created.

---

## M1 — Windows dev environment + first ESP32 upload

**Goal:** prove your PC + ESP32 + toolchain all work by uploading a tiny blink/"hello" sketch. No WiFi
or AWS yet. Sketch: [`firmware/M1_hello_esp32/M1_hello_esp32.ino`](../firmware/M1_hello_esp32/M1_hello_esp32.ino).

### 1. Install Arduino IDE 2.x
Download the Windows installer from <https://www.arduino.cc/en/software> ("Arduino IDE 2.x") and
install it.

### 2. Add the ESP32 board package
- **File → Preferences**.
- In **"Additional boards manager URLs"**, paste:
  `https://espressif.github.io/arduino-esp32/package_esp32_index.json`
- **OK**, then open **Tools → Board → Boards Manager**, search **esp32**, and install
  **"esp32 by Espressif Systems" (v3.x)**. (One-time ~200 MB download of the compiler + libraries.)

### 3. Install the USB-to-UART driver (so Windows sees the board as a COM port)
Look at the small chip next to the USB connector on your board:
- **CP2102 / CP2104** (Silicon Labs) → install the **CP210x Universal Windows Driver** from Silicon
  Labs: unzip it, right-click the `.inf` for x64 → **Install**.
- **CH340 / CH9102** (WCH) → install **CH341SER.exe** from WCH (often auto-installs on Win 10/11).
- **Not sure which?** Plug the board in and open **Device Manager → Ports (COM & LPT)**. Seeing e.g.
  "Silicon Labs CP210x (COM5)" means you're set; a **yellow ⚠️** means the driver is missing.

### 4. Select the board and port
- **Tools → Board → esp32 → "ESP32 Dev Module"**.
- **Tools → Port →** choose the COM port that appeared (e.g. `COM5`). If unsure which, unplug/replug
  and see which entry disappears/returns.
- Defaults are fine (Upload Speed 921600). If uploads are flaky, drop it to **115200**.

### 5. Upload the test sketch
- Open **`firmware/M1_hello_esp32/M1_hello_esp32.ino`** in the IDE.
- Click **Upload** (→). It compiles, then flashes.
- **If it hangs on `Connecting.....`:** press and **hold the BOOT button** on the board until the IDE
  shows "Writing…", then release. (Some boards: hold BOOT, tap EN/RST once, release BOOT.)
- If nothing happens at all, suspect a **charge-only USB cable** — use a **data** cable.

### 6. Watch it run
- Open **Tools → Serial Monitor**; set the baud (bottom-right) to **115200**.
- You should see the "hello from ESP32" banner, real chip info, and a **heartbeat** line every second.
  If your board has a user LED on GPIO2, it also blinks once per second.

### ✅ M1 done when
The Serial Monitor prints heartbeat lines at 115200 baud. That confirms upload, board, and the
two-way serial link all work. (LED blink is a bonus, not required.)

**Common snags:** garbled text = wrong baud (set 115200) · no COM port = driver or cable · upload
timeout = hold BOOT during "Connecting…".

---

## M2 — Local deauth detector (Serial output, no cloud yet)

**Goal:** sniff 802.11 management frames in monitor mode and flag deauth/disassoc floods, printing to
Serial. Sketch: [`firmware/M2_deauth_detector/M2_deauth_detector.ino`](../firmware/M2_deauth_detector/M2_deauth_detector.ino).

### 1. Tell it your WiFi name
Open the sketch and edit the one line near the top:
`#define HOME_WIFI_SSID "YOUR_WIFI_NAME"` → put your **2.4 GHz** network name (SSID) in the quotes.
(No password needed here — M2 only *listens*, it never connects. If your router shows one name for
2.4 GHz and 5 GHz, that's fine; the ESP32 only sees the 2.4 GHz one.)

### 2. Upload and open Serial Monitor (115200)
On boot it scans for your SSID, locks onto that AP's channel, and remembers its BSSID (MAC) so it can
tell attacks on *your* network apart from the neighbours'. You'll see:
`Locked to "MyWiFi" on channel 6  (BSSID AA:BB:CC:DD:EE:FF)`
then a compact `[status]` line every 5 seconds (counts are normally 0).

### 3. Test the detection path safely
In the Serial Monitor's input box, type **`t`** and press Enter. This *simulates* a detection so you
see the alert output format without launching a real attack: `!!! DEAUTH / DISASSOC FLOOD DETECTED`.

### ✅ M2 done when
It locks to your channel and the **`t`** test trigger prints the DEAUTH FLOOD DETECTED block — that
proves the sniff → detect → report path works.

### Testing with real attacks (optional, later)
Generating real deauth frames needs a second device and must ONLY ever target **your own** network.
Not required — the `t` trigger already proves the pipeline. We can revisit if you get a second ESP32.

### How it works (short version)
- **Promiscuous mode** = the radio passively listens to nearby 802.11 frames without connecting.
- **Management frames** (deauth/disassoc) are always **unencrypted**, so we can read them on a WPA2
  network with no password — that's the trick that makes this possible.
- **Deauth** frame = first byte `0xC0`; **disassoc** = `0xA0`.
- We count them per 5 s window; if the count crosses `DEAUTH_THRESHOLD` and we're past `COOLDOWN_MS`,
  it flags an attack. Those `#define`s at the top are yours to tune.
- This practice sketch also counts "everybody, disconnect" messages of *other* networks, so it can raise
  a false alarm where many networks are close together. The real sensor (M4) only counts messages in the
  name of your own router, leaves out repeats, and needs more of them.

---

## M3 — AWS IoT Core device + first encrypted test publish

**Goal:** give the ESP32 a cloud identity (X.509 certificate) and send its first *encrypted* MQTT
message to AWS IoT Core, then watch it arrive in the console. Two phases:

### Phase A — AWS Console (create the device's identity) — do this first
Full click-by-click guide: **[../cloud/aws-iot-setup.md](../cloud/aws-iot-setup.md)**. In short:
1. Create a least-privilege IoT **policy** — [`cloud/iot-policy.json`](../cloud/iot-policy.json).
2. Create a **Thing** named `WIDS_ESP32` with an **auto-generated certificate**; attach the policy.
3. **Download** the device certificate, private key, and Amazon Root CA 1 (private key is offered
   only once!).
4. Copy your **device data endpoint** (Settings → Device data endpoint).
5. Open **Test → MQTT test client** and subscribe to `wids/alerts`.

🔐 Never commit or share the private key (not even with me); `.gitignore` blocks it.

### Phase B — Firmware (send the encrypted test message)
Sketch: [`firmware/WIDS_ESP32/WIDS_ESP32.ino`](../firmware/WIDS_ESP32/WIDS_ESP32.ino).

1. **Install two libraries** — Arduino IDE → **Sketch → Include Library → Manage Libraries**:
   **PubSubClient** (Nick O'Leary) and **ArduinoJson** (Benoit Blanchon, v7).
   (`WiFiClientSecure` is already part of the ESP32 core.) The sketch has four files, and the IDE opens
   them together: `WIDS_ESP32.ino`, `wids_core.h`, `lan_scan.h` and `health.h`.
2. **Create `secrets.h`** — in `firmware/WIDS_ESP32/`, copy `secrets.example.h` and rename the copy to
   **`secrets.h`**, then fill it:
   - `WIFI_SSID` / `WIFI_PASSWORD` — your home WiFi.
   - `AWS_IOT_ENDPOINT` — the endpoint from Phase A.
   - Paste the **entire contents** of each downloaded file (open in Notepad, Select-All, Copy) over the
     matching `PASTE_...` line, keeping each file's own `-----BEGIN/END-----` lines:
     `AmazonRootCA1.pem`→`AWS_CERT_CA`, `…certificate.pem.crt`→`AWS_CERT_CRT`,
     `…private.pem.key`→`AWS_CERT_PRIVATE`.
   - `secrets.h` is gitignored, so it never gets committed.
3. **Choose the MQTT path** — in `WIDS_ESP32.ino`, put `//` in front of `#define USE_HTTPS_INGEST`.
   (The sketch uses HTTPS by default, because that path is free forever. You switch back at the end, see
   [ZERO-COST-FOREVER.md](ZERO-COST-FOREVER.md).)
4. **Set your country** — `COUNTRY` and `COUNTRY_CHANNELS` near the top. Without this the chip assumes
   channels 1 to 11, and a router on channel 12 or 13 is hard to reach.
5. **Upload** `WIDS_ESP32.ino` (Board = ESP32 Dev Module, Port = COM3).
6. **Serial Monitor (115200)** should show `[WIFI] joined "MyWiFi": router ...` and then
   `[CLOUD] report (... bytes): delivered`.
7. **Watch the AWS MQTT test client** (subscribed to `wids/alerts`) — the JSON appears live. Type
   **`t`** in Serial Monitor to send a test alert.

### ✅ M3 done when
A JSON test message from the ESP32 shows up live in the AWS IoT **MQTT test client** on `wids/alerts`.

### Troubleshooting (first ESP32→AWS connections often need one small fix)
- **`[WIFI] try 1 did not work`, again and again** → name or password in `secrets.h` wrong, or the
  network has no 2.4 GHz.
- **`no MQTT connection (state -2)`** → TLS/cert issue: check all 3 certs are pasted whole, the
  certificate is **ACTIVE**, the policy is **attached to the certificate**, and the **endpoint/region**
  are right.
- **`(state 5)`** (unauthorized) → policy problem, or the client ID isn't exactly `WIDS_ESP32`.
- **`NOT delivered`** → not connected, or the policy doesn't allow `wids/alerts` (topic is
  case-sensitive).
- **Serial says OK but nothing in the test client** → you're subscribed to a different topic/case;
  subscribe to `#` to see everything.

---

## M4 — Detect and send at the same time

**Goal:** combine M2 (detection) + M3 (encrypted publish) into the real device. The sensor is a normal
member of your WiFi and stays connected. At the same time it listens to all management frames on the
router's channel. When it detects a flood of "you are disconnected" messages in your router's name — or
you type `t` — it sends an encrypted alert to `wids/alerts`. Same sketch as M3:
[`firmware/WIDS_ESP32/WIDS_ESP32.ino`](../firmware/WIDS_ESP32/WIDS_ESP32.ino).

### Steps
1. Serial Monitor (115200): type **`t`** + Enter. Watch `[TEST] test alert queued` and
   `[CLOUD] alert (... bytes): delivered`. The JSON appears in your AWS MQTT test client.
2. Type **`s`** for the status: WiFi signal, devices found, free memory, last answer from the cloud.
3. Unplug the router for a minute. The sensor prints `connection lost`, keeps trying every 10 seconds and
   comes back by itself.

### Why not switch between listening and sending?
The first version did: it left the WiFi to listen and joined it again for every message. One message took
about 15 seconds, it was blind during that time, and a failed attempt was simply dropped. Listening and
being connected can go together, because both happen on the router's channel. An attack that throws the
sensor itself off the WiFi does not stop the alert either: it stays in a piece of memory that survives a
restart and is sent when the connection is back.

### What keeps it running
| Problem | What it does |
|---|---|
| WiFi gone | tries every 10 seconds, switches the radio off and on after 4 tries, restarts itself after 30 minutes |
| Cloud not reachable | tries again after 5 s, 15 s and 1 minute, then joins the WiFi again, then switches the radio off and on, and restarts itself after 15 minutes. If that did not help, the next restart waits 45 minutes |
| Program hangs | the watchdog restarts it after 2 minutes |
| Memory runs low, or is in pieces too small for an encrypted upload | restarts itself after 5 minutes |

After each restart the next report says why it happened. You see it in the app when you tap the sensor, and
in the email "The sensor is back online" when it was away for more than 30 minutes.

### ✅ M4 done when
Typing `t` produces an alert JSON in the MQTT test client, and the sensor comes back by itself after the
router was off.

---

## M5 — Cloud alerting: IoT Rule → Lambda → SNS email

**Goal:** when the device publishes to `wids/alerts`, automatically email you (also a phone
notification). All cloud-side, serverless, free. Full guide:
**[../cloud/cloud-alerting-setup.md](../cloud/cloud-alerting-setup.md)**.

In short (**order matters** — SNS first, then Lambda, then the Rule):
1. **SNS** → create Standard topic `wids-alerts` → add an **Email** subscription → **confirm** the link
   AWS emails you.
2. **Lambda** `wids-alert-handler` (Python) → upload the zip that `python tools/build_lambda_zips.py`
   makes (`cloud/build/wids-alert-handler.zip`) → timeout 15 seconds → set env var `SNS_TOPIC_ARN` → add
   the inline policy ([`cloud/lambda/lambda-sns-policy.json`](../cloud/lambda/lambda-sns-policy.json)) →
   log retention 7 days. Keep it **non-VPC** (a VPC would need a paid NAT gateway).
3. **IoT Rule** `wids_alert_rule` → SQL `SELECT * FROM 'wids/alerts'` → action **Lambda** →
   `wids-alert-handler`. The Lambda decides by itself what is worth an email.
4. **Test:** type `t` on the device → an email arrives within seconds.

### ✅ M5 done when
Typing `t` on the device lands an alert **email on your phone**. 🎉 That's the full project working end
to end: sensor → encrypted cloud → your pocket.

---

## M6 — Evil-twin / rogue-AP detection

**Goal:** detect a rogue access point impersonating your network — same SSID name, but an unknown BSSID.
Same sketch: [`firmware/WIDS_ESP32/WIDS_ESP32.ino`](../firmware/WIDS_ESP32/WIDS_ESP32.ino).

### How it works
In its first three scans ever, the sensor takes every access point with your network name as yours and
writes them to flash (`[TWIN] learned 2 access point(s) of ours`). After that it scans every 5 minutes. A
new access point with your name is reported when it was seen in **two** scans, at most once a day. An
access point the sensor itself is connected to counts as yours too, because it accepted your password. If
somebody else set that one up, you hear about it in another way: the cloud mails "Your WiFi has a new
access point".

New router, extender or mesh box? Type **`r`** in the Serial Monitor to learn again, or tap "This is
mine" at the alert in the app.

### Test it (real evil twin — on your OWN SSID only)
1. *(Optional, for faster testing)* temporarily set `TWIN_SCAN_MS` to `30000UL` and upload.
2. On a second phone/laptop, create a **hotspot named exactly like your WiFi** (e.g. `MyWiFi`), on
   2.4 GHz.
3. After two scans you see `[TWIN] another access point uses our name` and get the email
   `[WIDS] Evil-twin access point detected`.
4. Turn the hotspot off and set `TWIN_SCAN_MS` back to `300000UL`.

### ✅ M6 done when
Standing up a same-named hotspot triggers the email. Honest limits (good for the writeup): 2.4 GHz only,
and a twin that clones your *exact* BSSID can't be distinguished this way.

---

## M7 — Devices on the network

**Goal:** know who is connected right now, what each device is, and get one email when a device connects
that was never there before. This needs the `WidsAlerts` table ([HARDENING.md](HARDENING.md) step 2) and
the app ([DASHBOARD-APP.md](DASHBOARD-APP.md)).

### How it works
- **Who is there?** Every 5 minutes the sensor asks each address in the network "who has this address?"
  (ARP). A connected device has to answer that, on 2.4 GHz, 5 GHz and cable. Devices it already knows are
  asked every minute, because sleeping phones miss a question. No answer for 15 minutes = gone.
- **What is it?** Most devices tell the network something about themselves: phones give the router a name
  when they join (DHCP), computers answer with their Windows name (NetBIOS), TVs and speakers with a name
  and a model (mDNS, UPnP). Where nothing is said, the first half of the address tells the maker. The app
  always shows the reason next to the answer.
- **Is it new?** The cloud keeps the list, not the sensor. The first 24 hours are for getting to know the
  network. After that, a device that was never there before causes one email.
- **Phones that change their address:** a phone makes up another address for every WiFi name, and some
  change it every few weeks. The cloud recognises it by its own name, or by its looks and by the moment
  when one address falls silent and the other one appears, and keeps one entry
  ([how it decides](ALERTS.md#a-phone-with-a-new-address)).
- **Computers** are never linked by their name, because two computers can have the same one. A computer
  on cable *and* WiFi has two addresses, so it appears twice until you join the two in the app.

The first version listened for devices that *ask* the router to let them in. That also counted
neighbours' phones that never got in, and it missed everything on 5 GHz.

### Test it
1. Type **`s`** in the Serial Monitor. After about a minute it lists the devices with their names.
2. Open "Devices" in the app. The connected ones are green. Tap one to see what it is, why the system thinks
   so, and at which hours it was connected.
3. After the first day, connect a device that was never on your WiFi. You get the email
   `[WIDS] New device joined`, with what the device is behind it.

   Don't want to wait a day? DynamoDB → Explore items → `WidsAlerts` → the item with `device` = `META` →
   set `learn_until` to `1`.

### ✅ M7 done when
The app lists your devices, and a new device causes one email.

### Honest limits (for the writeup)
A device that says nothing about itself and hides its address stays "phone or tablet, probably". A guest
network is usually separated from the home network, so the sensor cannot see the devices in it.

---

## M8 — Polish + portfolio packaging
The finish line: optional touch-pin UX, a demo recording, and finalizing README/SETUP/COST-SAFETY so
the repo reads as a real project. Coming next.
