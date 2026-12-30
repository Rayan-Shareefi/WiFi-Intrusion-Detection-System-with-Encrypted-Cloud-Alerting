# 🔐 Security Review — WiFi Intrusion Detection System

**Scope:** device firmware (`firmware/WIDS_ESP32/`), AWS IoT policy, Lambda + its IAM role, SNS/IoT
Rule wiring, and secrets handling.
**Context:** a home / portfolio project on the AWS free tier. Severities are rated for that context
(a home sensor), not an enterprise system.

**Overall posture: good.** The design already follows several real security best practices —
mutual TLS, least-privilege IAM, no secrets in source control, and a cost-safe serverless
architecture. The findings below are hardening opportunities and reliability gaps, not critical holes.

> The review was written for the first version. What version 2.0 changed is in the next section; the
> findings below keep their original text.

---

## Version 2.0 (December 2026)

**Findings that are solved**

| # | Now |
|---|-----|
| F1 | The length guard is the first thing the listening function does. |
| F3 | Not needed on the HTTPS path: when the Lambda fails it answers with an error, and the sensor sends the message again. |
| F5 | An alert waits in memory that survives a restart (up to six of them) and is sent when the connection is back. A power cut still loses it. |
| F6 | A report every 5 minutes, an alarm after 30 minutes of silence, and afterwards an email with the reason. A watchdog restarts the board when the program hangs. |
| F7 | Every kind of alert and every address has its own limit: the same thing is mailed once per 24 hours. |
| F8 | The Lambda removes control characters, cuts every text to a fixed length and keeps every number in a range. Broken messages are tested. |

**Still open:** F2 (flash encryption), F9, F10. F11 is smaller: the first day ends with an email that lists
every device the sensor accepted, and an access point that is new but knows your password is reported.

**What is new, and what was done about it**

| New | Risk | Answer |
|---|---|---|
| The sensor is a member of the network all day and reads DHCP, NetBIOS, mDNS and UPnP answers | A device in the network can send broken packets | Every read checks the length first and every text is copied into a fixed size. The tests feed it random and cut-off packets. |
| Devices choose the names that appear in emails and in the app | A name that contains HTML or line breaks | Cleaned in the Lambda, shown as plain text in the app, and a content security policy lets the browser run only the page's own script. |
| A phone that changed its private address is recognised by its name, or because it looks the same and appears within three minutes after the old address fell silent | A stranger who already has the WiFi password has a phone that looks like yours, or names it like yours, and joins just when yours has left | There is no email at first; the app shows the address under your phone and says that it joined it by itself. As soon as both are connected at the same time they are separated, and the email follows. Without that timing or name there always is an email. Real addresses (computers, TVs) are never joined by the system. |
| The dashboard can write | A stolen token could change names or clear the lists | Its role may write only the entries `DEV` and `MUTE`, never alerts. "Clear all" for alerts only hides them, so the records stay in the table for 90 days. Changes need the token in a header, which another website cannot send. |
| The dashboard shows at which hours of the last 7 days each device was connected | Whoever has the token can see when people are at home | It is only shown with the token, and only the last 7 days are kept. Share the token with nobody who should not know that. |
| The Lambda asks `api.macvendors.com` who made a device | The service learns that somebody asked about a maker | Only the maker's half of the address is sent, normally once per device. `MAKER_LOOKUP` = `off` switches it off. |
| An attacker chooses the address of a fake access point | It could take an address that the system uses for a note of its own, and be taken for one of yours | Only a note that contains an address counts as "This is mine". The tests try it. |
| A flood of "disconnect" messages that is about as strong as the router's own signal counts as the router itself and is not mailed | An attacker whose signal reaches the sensor about as strong causes no email either | On purpose: routers send such bursts themselves, and nobody reads alerts that are mostly false. The app lists it and says how it was judged. One to five metres between sensor and router make a match unlikely. |
| The system never blocks anybody | An unwanted device stays connected until you act | On purpose: a wrong guess must not take the WiFi away from anybody. The email says what to do in the router. |

---

## ✅ Strengths (already done well — keep these, and talk about them in interviews)
- **Mutual TLS with server-cert validation** (`setCACert` + client cert/key) — both ends authenticated.
- **Least-privilege IoT policy** — device can only `Connect` as `WIDS_ESP32` and `Publish` to
  `wids/alerts`; no subscribe, no wildcard.
- **Least-privilege Lambda role** — one topic, one table, one metric namespace.
- **No secrets in git** — `secrets.h`, `*.pem`, `*.key` are `.gitignore`d; the private key never
  leaves the device.
- **Cost-safe & attack-surface-small** — non-VPC (no NAT), one region, Budgets + billing alarm, root
  MFA + a separate IAM admin, short log retention.
- **Robust device logic** — tiny ISR-style sniffer callback, reconnect timeouts, watchdog, alert limits,
  and access points remembered in flash.

---

## Findings

| # | Severity | Area | Finding | Recommendation |
|---|----------|------|---------|----------------|
| F1 | **Medium** | Firmware | The sniffer callback reads fixed offsets `payload[0..21]` **without checking the frame length** (`rx_ctrl.sig_len`). A malformed/truncated 802.11 frame could cause an out-of-bounds read → crash/reboot (a cheap DoS against your sensor). | Add a length guard at the top of the callback (snippet below). |
| F2 | **Medium** (physical) | Firmware | Private key + WiFi password sit in **plaintext flash** (no flash encryption / secure boot). Someone with physical possession could dump the key and impersonate the device. Blast radius is limited by the least-privilege policy (publish to one topic only). | For a "production" story, enable **ESP32 flash encryption + secure boot**; at minimum document the risk. |
| F3 | **Low** | Cloud reliability | The **IoT Rule has no error action / DLQ** — if the Lambda fails, the alert is dropped silently. | Add an error action (e.g., a second SNS/CloudWatch action) or a DLQ. |
| F4 | **Low** | Cloud / cost | **No cloud-side rate/spend guard.** A malfunctioning or compromised device could exceed SNS's 1,000 free emails/mo (cost) or cause alert fatigue. | A **CloudWatch alarm on Lambda invocations** (e.g., >100/hr) as a runaway-device tripwire. |
| F5 | **Low** | Firmware | **No offline buffering.** If WiFi is down when an attack is detected, `connectWiFi()` times out and the event is dropped. | Buffer the alert to NVS and flush on reconnect. |
| F6 | **Low** | Availability | **No device-offline detection.** If the ESP32 dies, alerts silently stop and you won't know. | Add a periodic **heartbeat** + a cloud alarm on "no heartbeat in N minutes" (dead-man's switch). |
| F7 | **Low** | Firmware | A **single shared cooldown** (`g_lastAlert`) is used for all three detections, so one alert can suppress a *different* detection type for the cooldown window. | Track cooldown **per event type**. |
| F8 | **Info** | Cloud | Lambda doesn't validate/sanitize incoming fields. Risk is low (only the authenticated device can publish), but it's good defense-in-depth. | Cap field lengths and strip control chars before building the email. |
| F9 | **Info** | Cloud | **SNS topic & CloudWatch logs are not KMS-encrypted (SSE).** Fine for a home project; KMS adds cost. | Note it; enable SSE only if you later handle sensitive data (mind KMS cost). |
| F10 | **Info** | Account | **CloudTrail not enabled.** Management-event logging is free and adds account-level auditing. | Enable a CloudTrail trail (management events) — cheap security-portfolio win. |
| F11 | **Info** | Design | **Trust-on-first-use baselines** (evil-twin at boot, device learning window): an attacker present at baseline time is trusted. | Documented limitation; optionally seed baselines from a known-good list. |

### F1 — the one code fix I'd apply first *(done; the function is called `onFrame` now)*
Add this guard as the first lines of `snifferCallback` (`firmware/WIDS_ESP32/WIDS_ESP32.ino`):
```cpp
void IRAM_ATTR snifferCallback(void *buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;
  const wifi_promiscuous_pkt_t *ppkt = (wifi_promiscuous_pkt_t *)buf;
  if (ppkt->rx_ctrl.sig_len < 24) return;   // <-- guard: need a full 802.11 MAC header before indexing
  const uint8_t *p = ppkt->payload;
  ...
}
```
(24 bytes = frame-control + duration + the three MAC addresses + sequence — everything the parser reads.)

---

## Prioritized recommendations

**Now (quick, high-value):**
1. **F1** frame-length guard (a few lines; prevents a crash-DoS).
2. **F6** device heartbeat + "sensor offline" alarm (a monitor you can't tell is dead is worth little).
3. **F4** CloudWatch alarm on Lambda invocations (protects your $0 and catches a runaway device).

**Next:**
4. **F3** IoT Rule error action/DLQ · **F7** per-type cooldown · **F5** offline buffering (NVS).
5. **F10** enable CloudTrail · **F8** Lambda input validation.

**Later (deeper, great résumé material):**
6. **F2** flash encryption + secure boot on the ESP32.
7. A certificate **rotation/revocation** plan (rotate the device cert; practice revoking it in IoT Core).

---

## Feature roadmap (what to build next)

**Done since this review:** heartbeat + offline alarm, alert history dashboard, and a "what does it mean, is
it bad, what to do" in every alert.

**Medium:**
- **More detections:** beacon floods, WPS-attack attempts, karma/probe-request logging, PMF-bypass
  attempts. Each is just another `event` type through the same pipeline.
- **Two-way control:** subscribe to a `wids/cmd` topic to arm/disarm/ack from your phone (expands the
  IoT policy by one `Subscribe`/`Receive` statement).
- **Flash encryption + secure boot** (also F2).

**Stretch (portfolio standout):**
- **Multi-sensor mesh:** 2–3 ESP32s on different channels, correlated in the cloud — directly
  addresses the single-channel / 2.4 GHz-only limitation.
- **OTA signed firmware updates.**
- **Companion "router guardian"** (from our earlier chat): a free script that watches for router
  config changes / admin access — complements the device.

---

## Threat model (brief)
- **Assets:** the home WLAN's availability, the device's identity/credentials, the AWS account (cost).
- **Adversaries:** a nearby attacker running deauth/evil-twin tools; a curious insider on the WiFi;
  someone with physical access to the device.
- **In scope:** detecting 2.4 GHz management-frame attacks + unauthorized joins, and alerting securely.
- **Out of scope (documented):** 5 GHz, exact-BSSID clones, decrypting user traffic, real-time router
  admin-access detection, PMF-protected networks.

---

## Severity legend
**Medium** = worth fixing soon (crash/DoS or physical key exposure). **Low** = reliability/cost gap,
fix when convenient. **Info** = good-practice hardening / documented design trade-off. *(No High/
Critical findings.)*
