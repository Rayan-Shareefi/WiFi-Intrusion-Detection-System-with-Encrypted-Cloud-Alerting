# Updating to version 2.0

For a WIDS that is already running with the first version. It takes about half an hour and every
step is free. Building it for the first time? Follow [SETUP.md](SETUP.md) instead.

> **You have done all of this before, and only want the newest app and emails?** That takes five minutes:
> make the two zip files (step 1), then upload them (step 2, point 4, and step 3, point 3). The permissions,
> the settings and the table stay as they are.
>
> **Newest change, 30 December 2026:** a phone that changes its address stays one entry
> ([how that works](ALERTS.md#a-phone-with-a-new-address)), and the lists scroll smoothly on a computer without
> graphics acceleration. Both zips are new, the sensor is not.
>
> **The sensor has a new version too (2.1, December 2026).** It repairs a stuck connection to the cloud within
> about 15 minutes and remembers why an upload failed. Upload it as in step 4, points 1 to 5 and 7.

What changes:

- The sensor stays connected to the Wi-Fi and listens at the same time. It reports every 5 minutes,
  comes back by itself after a problem, and then says what the problem was.
- An attack alert needs far more messages now, and only ones in the name of your own router. The first
  version called 20 messages an attack and counted every repeat, so normal behaviour of the router could
  set it off. When the router itself most likely sent them, for example while it restarts, only the app shows
  it and there is no email.
- The device list shows who is on the network right now, also on 5 GHz and on a cable, with the best
  available answer to "what is it?" and the reason for that answer.
- In the app you can name devices, see at which hours of the last week each one was connected, and clear the
  alerts or the devices with one button. A phone that changes its address stays one entry.
- Every email says what happened, whether it is bad, and what to do. All of them are listed in
  [ALERTS.md](ALERTS.md).

**Do the cloud first.** The new cloud functions also understand the old sensor, so nothing stops
working in between, and the false attack emails already end at that point.

---

## 1. Make the two zip files

In the project folder:

```
python tools/build_lambda_zips.py
```

This writes `cloud/build/wids-alert-handler.zip` and `cloud/build/wids-dashboard.zip`. There are no
passwords or tokens in them.

## 2. The alert handler

AWS console, region **Europe (Frankfurt)**, **Lambda**, function **`wids-alert-handler`**:

1. **Permissions.** Configuration, Permissions, click the role name. Open the policy
   `wids-sns-publish`, then Edit, JSON. Replace all of it with
   [lambda-sns-policy.json](../cloud/lambda/lambda-sns-policy.json) and put your 12-digit account
   number in both places where it says `ACCOUNT_ID` (you find it in the menu at the top right; leave
   out the dashes). Next, Save changes.
2. **Time.** Configuration, General configuration, Edit: Timeout **0 min 15 sec**. Save.
3. **Settings.** Configuration, Environment variables, Edit. Keep `SNS_TOPIC_ARN`, `TABLE_NAME` and
   `INGEST_TOKEN` as they are, and add:

   | Key | Value |
   |---|---|
   | `DASHBOARD_URL` | the address of your dashboard, so that the emails can link to it |
   | `UTC_OFFSET_HOURS` | your time zone, for the times in the emails (`3` for Saudi Arabia, which is also the default) |

4. **Code.** Code, Upload from, .zip file, choose `wids-alert-handler.zip`, Save.

## 3. The dashboard

The same in the function **`wids-dashboard`**:

1. Permissions: open the policy `wids-dashboard-read` and replace it with
   [dashboard-policy.json](../cloud/lambda-dashboard/dashboard-policy.json), again with your account
   number in both places. The dashboard may now also save what you change in the app: names, types, and
   that you cleared a list. It still cannot change or delete an alert.
2. Time: Timeout **0 min 15 sec**.
3. Code: Upload from, .zip file, `wids-dashboard.zip`.

Open the dashboard. It asks for the same token as before and looks like before, with more behind it.
[What you can do with it](DASHBOARD-APP.md#6-what-you-can-do-with-it) is explained in its own guide.

A note at the top says that the sensor still runs the first program. That is the next step.

## 4. The sensor

1. Connect the board to the computer with a USB **data** cable.
2. Open `firmware/WIDS_ESP32/WIDS_ESP32.ino` in the Arduino IDE. Your `secrets.h` stays as it is.
3. Outside Saudi Arabia: change `COUNTRY` and `COUNTRY_CHANNELS` near the top.
4. Upload. It is finished when the last line says `Hard resetting via RTS pin...`. That window only shows
   the upload, so you cannot type there.
5. Open **Tools, Serial Monitor** and choose **115200** baud. After about ten seconds it looks like this:

   ```
   === WIDS sensor 2.1 ===
   [HEALTH] last start: power
   [WIFI] joined "MyWiFi": router AA:BB:CC:DD:EE:FF, channel 6, -52 dBm, IP 192.168.1.50
   [CLOUD] report (430 bytes): delivered
   ```

6. Type `t` in the line at the top of the Serial Monitor, then Enter. An email "[WIDS] Test alert"
   arrives within seconds. Type `s` to see the devices it has found.

   Is the computer far from the router? Then the connection can fail here although everything is right. Do
   point 7 first; the app says ONLINE within two minutes.
7. Put it in its place. Two things decide whether it stays online:
   - **Power:** a phone charger (1 A or more) and a short, good cable. Not the USB port of a
     computer, TV or router: many of those switch off or are too weak.
   - **Place:** one to five metres from the router. The app shows the signal on the card of the sensor. A
     value between -40 and -65 dBm is good. The card turns yellow below -75, because the sensor then drops
     out easily.

| It says | What to do |
|---|---|
| `[WIFI] try 1 did not work` again and again | Check `WIFI_SSID` and `WIFI_PASSWORD`. The network must have 2.4 GHz switched on. If it worked before, the sensor is probably too far from the router. |
| `refused: ALERT_BEARER_TOKEN and the Lambda's INGEST_TOKEN differ` | Copy the token again. The two must be exactly the same. |
| `LAMBDA_URL ... is the dashboard's address` | There are two functions with two addresses. This one needs the address of `wids-alert-handler`. |
| `last start: weak_power` | Another charger or cable. |

## 5. The offline alarm

Do this after the sensor runs version 2.0. The first version only reported every 30 minutes, which is
too slow for these settings.

CloudWatch, All alarms, **`wids-sensor-offline`**, Actions, Edit:

1. Statistic **Sum**, Period **15 minutes**, condition **Lower/Equal 0**.
2. Additional configuration: Datapoints to alarm **2 out of 2**, and **Treat missing data as bad
   (breaching threshold)**.
3. Next, Next. As the alarm description, paste:

   ```
   The sensor has been silent for more than 30 minutes, so nothing is watching your WiFi right now.
   1. Does the internet at home work? If not, that is the reason, and the sensor comes back by itself.
   2. Is the light on the sensor on? If not, check the plug and the cable.
   3. Light on and internet fine? Unplug the sensor for 10 seconds and plug it in again.
   When it is back you get the email "The sensor is back online", with the reason.
   ```

4. Next, Update alarm.

## 6. Two settings of the table

DynamoDB, Tables, **`WidsAlerts`**, Additional settings:

- **Time to Live (TTL):** switch it on for the attribute `ttl`, if it is not on yet. Old alerts are
  then deleted after 90 days.
- **Read/write capacity:** must say **Provisioned**. 1 and 1 is enough. Up to 25 and 25 is free, so
  5 and 5 is a comfortable choice.

---

## The first day

- For 24 hours there are no emails about new devices. The sensor is getting to know the network, so
  it helps when everybody comes home with their phone once and the TV is switched on once.
- Then you get one email with the whole list. Give the devices their names in the app.
- From then on you get one email when a device connects that is not on the list.

Not sure which device is which? Tap it in the app: it shows at which hours of the last 7 days the device
was connected. A phone that appears when somebody comes home is probably theirs.

Want to start the list again? In the app: **Devices**, **Clear all**. After that the network gets a new
first day.
