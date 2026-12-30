# 📱 Dashboard App — alerts + devices on desktop and iPhone (M9)

A **$0** cross-platform dashboard: one Lambda serves both the web page and its data
(from the DynamoDB table), reached through a free **Lambda Function URL** — no App Store, no
hosting, no API Gateway. On iPhone, "Add to Home Screen" makes it launch like a native app.

```
ESP32 → alert-handler Lambda → DynamoDB
                                   ↑ reads everything, writes only what you change in the app
   phone / laptop ──HTTPS──► dashboard Lambda (Function URL)  → serves page + JSON
```

## Prerequisites (from earlier steps)
- The **DynamoDB `WidsAlerts` table** exists ([docs/HARDENING.md](HARDENING.md) step 2).
- The **alert-handler Lambda** re-deployed with `TABLE_NAME=WidsAlerts` set.
- The **firmware uploaded** (it reports every 5 minutes which devices are on the network).

## 1. Create the dashboard Lambda
1. Console → **Lambda → Create function → Author from scratch**.
2. Name **`wids-dashboard`**, Runtime **Python 3.13** → **Create function**.
3. In the project folder, run `python tools/build_lambda_zips.py`. It makes `cloud/build/wids-dashboard.zip`,
   with the program and the page in it.
4. **Code** tab → **Upload from** → **.zip file** → that file → **Save**.
5. **Configuration → General configuration → Edit** → Timeout **0 min 15 sec** → **Save**.

## 2. Environment variables
Lambda → **Configuration → Environment variables → Edit → Add**:
| Key | Value |
|---|---|
| `TABLE_NAME` | `WidsAlerts` |
| `DEVICE_NAME` | `WIDS_ESP32` |
| `DASH_TOKEN` | **a long random passphrase you invent** (e.g. 20+ random characters) |

The `DASH_TOKEN` is what unlocks the dashboard — treat it like a password. You can change it any time
here (everyone is then logged out).

## 3. Permissions (least-privilege)
- **Configuration → Permissions** → click the **role name** (opens IAM) → **Add permissions → Create
  inline policy → JSON** → paste [`cloud/lambda-dashboard/dashboard-policy.json`](../cloud/lambda-dashboard/dashboard-policy.json),
  with your 12-digit account number in both places where it says `ACCOUNT_ID` → name it
  `wids-dashboard-read` → **Create policy**.
- It may read the table, and change only two kinds of entries: devices (`DEV`) and your notes (`MUTE`:
  access points you called yours, and when you cleared a list). It cannot change or delete alerts.

## 4. Create the Function URL (the free public HTTPS endpoint)
- Lambda → **Configuration → Function URL → Create function URL**.
- **Auth type = NONE** (the page is public; the *data* is protected by your token — see security note).
- **Create**, then **copy the URL** (looks like `https://xxxx.lambda-url.eu-central-1.on.aws/`).

## 5. Open it
- **Desktop:** open the URL → enter your `DASH_TOKEN` → you're in. It auto-refreshes every 15 s.
- **iPhone:** open the URL in **Safari** → tap **Share → Add to Home Screen**. It installs an app-like
  icon that launches full-screen. Enter the token once.

(Type `t` on the ESP32 to generate a test alert and watch it appear.) Alert history auto-expires after 90
days if you enable DynamoDB TTL on the `ttl` attribute.

## 6. What you can do with it
**The first page**

| Part | What it shows |
|---|---|
| **Top** | Is the sensor online, how many alerts are there, and when did it last report? |
| **Alerts** | Tap it for all alerts, the newest first. Tap one: what happened, is it bad, what to do ([all alerts](ALERTS.md)). The same thing within a day is one entry with a count. Red: look at it now. Yellow: look when you have time. Blue: most likely harmless. |
| **Devices** | `5/9` means that 5 of the 9 devices on your list are connected. Tap it for the list: connected devices are green, the others are gray and further down. The first line counts what they are ("4 phones, 3 computers, 2 TVs"), because a few people quickly have a dozen devices. "same as ...?" on a card: this may be a phone you already have, back with a new address. |
| **Router and sensor** | They are not in the list of devices. Tap the sensor for its WiFi signal, its memory and the reason for each restart. Its card turns yellow when the signal is too weak. |

**Tap a device**

| Part | What you can do |
|---|---|
| **What it is** | The best answer the system has, always with the reason. |
| **Name** | "My PC", "Dad's phone". The name stays, also when the device gets another IP address. |
| **Type** | If the app guessed wrong, choose the right one. Your answer wins. |
| **Same device as** | Joins two entries that are one device: a phone with a new address, or a computer on cable and WiFi. For most phones the app does it by itself ([how it decides](ALERTS.md#a-phone-with-a-new-address)). When it is not sure, it asks, and "Yes, the same device" is enough. For computers you decide, because two computers can have the same name. |
| **Its addresses** | All addresses this device has used. "Not the same" separates one again. |
| **When it was connected** | The last 7 days with one square per hour. No square: the sensor was off at that hour. |
| **Remove from the list** | Forgets a device that is not connected. If it connects again it counts as new. |

**Clear all**

- In **Alerts** it empties the list. New alerts appear as usual.
- In **Devices** it removes every device that is not connected right now. The connected ones stay, because the
  sensor sees them. You choose whether the devices you named stay too. The next 24 hours are then like the
  first day: no email for each device, and one email with the complete list at the end.

**Whose device is this?** Look at when it was connected. A phone that appears when somebody comes home is
probably theirs. Many phones also tell their name the next time they join the WiFi, and it then shows up by
itself.

**Nobody is ever blocked.** The app and the sensor only show who is there. If somebody should not be on your
WiFi, change its password in the router.

Want to see it first, without AWS and without a sensor? Open the [live demo](https://wids-demo.vercel.app), or
run `python tools/preview_dashboard.py` to have the app on your computer with made-up devices. The live demo is
made from this app. When you change the app, `python tools/build_demo.py` makes the demo again.

---

## 🔒 Security note (worth understanding)
The Function URL uses **Auth type NONE**, so the *URL* is publicly reachable — but the data, and every
change, need the correct `x-wids-token` header (compared with a constant-time `hmac`). Another website
cannot send that header, so it cannot change anything in your name either. The page itself holds no
secrets; it prompts for the token and stores it in your browser. Names that devices choose for
themselves are shown as plain text, never as HTML, and the browser may only run the one script that
belongs to the page.
- Use a **long, random** `DASH_TOKEN`.
- **Rotate** it anytime by editing the env var.
- Don't post your Function URL publicly.
- Whoever has the token also sees at which hours each phone was at home. Give it only to people who may know
  that.
*(For a stricter setup you could switch the Function URL to IAM auth, but that breaks simple browser
access — the token approach is the right trade-off for a personal dashboard.)*

## 💯 Cost
**$0.** Lambda + Function URLs are always-free at this volume, and DynamoDB reads stay in the free
tier. No API Gateway, no hosting, no App Store fee.

## Troubleshooting
- **"index.html is missing"** → only the Python file was uploaded. Upload the zip (step 1).
- **"Waiting for the sensor"** → nothing has reached the table yet. Is `TABLE_NAME` set in the alert
  handler, and does the sensor print `[CLOUD] report: delivered`?
- **"The sensor still runs its first program"** → upload version 2.0 of the sketch
  ([UPDATE.md](UPDATE.md)).
- **Every device causes an email after "Clear all"** → the alert handler still has its old code. Upload both
  zips ([UPDATE.md](UPDATE.md)).
- **"AWS refused this. The dashboard's role still has the old permissions"** → step 3 again.
- **Wrong token** → re-enter it. **Connection error** → check the Function URL.
- **Shows OFFLINE** → no report for 16 minutes (it reports every 5). Unplug the sensor for 10 seconds; it
  connects within two minutes. If it keeps going offline, put it closer to the router. Tap the sensor to see
  the reason for each restart.
- **A device in the house is missing** → is it on the guest network, or on another router? The sensor can only
  see the network it is in. A sleeping phone can take up to 5 minutes to appear.
