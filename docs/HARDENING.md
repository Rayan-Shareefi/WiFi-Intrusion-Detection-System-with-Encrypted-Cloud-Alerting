# 🛠️ Hardening & Features — Console Steps

Applies the security-review fixes and features. **Code is already updated** in the repo — you just
re-deploy the Lambda, re-upload the firmware, and do the small console steps below.

> Do you already have all of this and only want version 2.0? [UPDATE.md](UPDATE.md) is shorter.

> 💯 **Cost:** everything here stays **$0** — Lambda, SNS, CloudWatch (10 alarms / 10 custom metrics
> free), and DynamoDB (always-free 25 GB + 25 provisioned RCU/WCU). **The one thing to get right:**
> create the DynamoDB table in **Provisioned** capacity within the free tier (steps below) — *not*
> On-Demand, which has no always-free request tier.

Order: re-deploy Lambda code → (optional) DynamoDB table → update Lambda IAM + env → alarms → IoT Rule.

---

## 1. Re-deploy the Lambda + re-upload the firmware
- **Lambda:** run `python tools/build_lambda_zips.py` in the project folder. Then open
  `wids-alert-handler` → **Code** → **Upload from** → **.zip file** →
  `cloud/build/wids-alert-handler.zip` → **Save**. (It is two files since version 2.0, so pasting one of
  them is not enough.)
- **Time limit:** **Configuration → General configuration → Edit** → Timeout **0 min 15 sec** → **Save**.
- **Firmware:** re-upload [`firmware/WIDS_ESP32/WIDS_ESP32.ino`](../firmware/WIDS_ESP32/WIDS_ESP32.ino).

At this point email alerts still work exactly as before. The steps below light up the extras.

---

## 2. (Optional, but recommended) DynamoDB history table — backend for the dashboard/app
1. Console → **DynamoDB → Tables → Create table**.
2. **Table name:** `WidsAlerts`
3. **Partition key:** `device` — type **String**
4. **Sort key:** `ts` — type **⚠️ Number** (the dropdown defaults to *String* — you MUST change it)

   > **If `ts` is created as String, every write silently fails** and the table stays empty forever.
   > DynamoDB rejects a Number value for a String key. The clue is a `ValidationException` in the
   > Lambda's CloudWatch logs. Fix = delete the table and recreate it with `ts` as **Number**
   > (it's empty, so nothing is lost).

5. **Table settings → Customize** → **Read/write capacity = Provisioned** → **turn OFF auto-scaling**
   → set **Read = 1** and **Write = 1** capacity units. *(Well inside the always-free 25/25 → $0. That
   limit is for all your tables together, so 5 and 5 is fine too.)*
6. **Create table.**

Then tell the Lambda to use it:
- Lambda → **Configuration → Environment variables** → add `TABLE_NAME` = `WidsAlerts` → **Save**.
- In the same place, for the emails: `DASHBOARD_URL` = the address of your dashboard, and
  `UTC_OFFSET_HOURS` = your time zone (`3` is Saudi Arabia and the default).
- Table → **Additional settings → Time to Live (TTL)** → switch on, attribute `ttl`. Old alerts are then
  deleted after 90 days.

*(Without the table, attacks and copies of your network are still mailed. The device list, new-device
emails and the app need it.)*

---

## 3. Update the Lambda's IAM permissions
The Lambda also writes a metric, and it keeps its records in the table.
- Lambda → **Configuration → Permissions** → click the **role name** (opens IAM).
- Edit the existing `wids-sns-publish` inline policy (or add a new one) → **JSON** → paste
  [`cloud/lambda/lambda-sns-policy.json`](../cloud/lambda/lambda-sns-policy.json), with your 12-digit
  account number in both places where it says `ACCOUNT_ID` → **Save**.
- It may do exactly this: publish to the one topic, write metrics named `WIDS`, and read and write (not
  delete) in the one table.
- `PERMISSION MISSING` in the Lambda's CloudWatch log means that the old policy is still there.

---

## 3b. Update the IoT Rule SQL (do this — it's what makes the metric appear)
The original rule filtered out the boot ping, which also blocked the liveness signal. The Lambda now
decides what to email on its own, so the filter is no longer needed.
1. **AWS IoT Core → Message routing → Rules → `wids_alert_rule` → Edit**.
2. Change the SQL to simply:
   ```sql
   SELECT * FROM 'wids/alerts'
   ```
   *(Dropping `WHERE event <> 'device_online'`. Don't worry — the Lambda treats `device_online` and
   `heartbeat` as reports and never emails them by themselves.)*
3. **Update**.

---

## 4. "Sensor offline" alarm (feature F6 — dead-man's switch)
The sensor reports every 5 minutes. This alarm sends an email when nothing arrived for 30 minutes.

> ⚠️ **The `WIDS` namespace won't exist until the device publishes its first liveness ping.**
> CloudWatch only creates a custom metric once a datapoint arrives. So do these first:
> 1. Steps 1–3b above (Lambda re-deployed **with the new code**, IAM includes
>    `cloudwatch:PutMetricData`, rule SQL updated), **and**
> 2. **re-upload the firmware**.
>
> The sensor reports right after it starts → the Lambda emits the metric → within **1–2 minutes** `WIDS`
> appears under **CloudWatch → Metrics → Custom namespaces**.

Once the metric exists:
1. Console → **CloudWatch → All alarms → Create alarm → Select metric**.
2. **Custom namespaces → WIDS → Metrics with no dimensions → `HeartbeatReceived`** → **Select metric**.
3. **Statistic = Sum**, **Period = 15 minutes**.
4. Condition: **Lower/Equal** threshold, **≤ 0** (i.e., no report in that time).
5. **Additional configuration → Datapoints to alarm = 2 out of 2**, and **Treat missing data as =
   Breaching** (this is what makes "silence" trigger the alarm).
6. **Notification → send to the `wids-alerts` SNS topic** → name it `wids-sensor-offline`.
7. **Alarm description:** this text is in the email, so write down what to do. A ready one is in
   [UPDATE.md](UPDATE.md#5-the-offline-alarm) → **Create**.

Now if the device loses power or WiFi for more than half an hour, you get an email. When it reports
again, the Lambda sends "The sensor is back online" with the reason. Both only come by email; the app shows
ONLINE or OFFLINE at the top.

### 🔍 Still can't find `WIDS` / `HeartbeatReceived`?
Work down this list — it's almost always one of these:
- **Wrong region.** CloudWatch must be on **Europe (Frankfurt) eu-central-1**.
- **Looking in the wrong place.** It's under **Metrics → Custom namespaces → WIDS**, *not* under the
  AWS namespaces.
- **Lambda not re-deployed** with the new code (the metric call only exists in the updated version).
- **Missing IAM permission** — the role needs `cloudwatch:PutMetricData` (step 3).
- **Device hasn't published.** Open **Lambda → Monitor → View CloudWatch logs**: you should see
  `Report {...}` every 5 minutes. No log lines at all = the message never reached the Lambda (check the
  address in `secrets.h`, or the rule with IoT Core). A `metric error:` line = the IAM permission is
  missing.
- **Too soon.** Give it 1–2 minutes after the first datapoint.

---

## 5. "Runaway device" alarm (finding F4 — protects your $0)
1. **CloudWatch → Create alarm → Select metric → Lambda → By Function Name →
   `wids-alert-handler` → Invocations**.
2. **Statistic = Sum**, **Period = 1 hour**, threshold **Greater > 100** (tune to taste).
3. Notify the `wids-alerts` topic → name it `wids-runaway-lambda` → **Create**.

Catches a misbehaving/compromised device before it could ever dent the free tier. Normal is 12 an hour
plus one for each device that arrives.

---

## 6. IoT Rule error action (finding F3 — no silent drops) — *optional*
1. **AWS IoT Core → Message routing → Rules → `wids_alert_rule` → Edit**.
2. Scroll to **Error action → Add error action → Republish to AWS IoT topic**, topic `wids/errors`.
3. **IAM role (required for this action):** the dropdown starts empty and the action shows as invalid
   until you pick one. Click **Create new role**, name it e.g. `wids-rule-error-role` → **Create**.
   AWS attaches the right policy automatically and selects it. *(IAM roles are free.)*
4. **Update**.

> 💡 This step is genuinely **optional** — the console labels it so, and nothing else depends on it.
> If the IAM role is a hassle, click **Remove** on the error action and save.
>
> To actually *see* errors, subscribe to `wids/errors` in the **MQTT test client** (republished
> messages aren't stored anywhere). Choosing the **CloudWatch Logs** error action instead keeps a
> durable record — also fine, and it needs a role the same way.

Now if the Lambda action ever fails, the message isn't lost silently.

---

## ✅ Done when
- Re-deployed Lambda + re-uploaded firmware.
- (If using history) `WidsAlerts` table exists, `TABLE_NAME` env set, IAM updated.
- `wids-sensor-offline` and `wids-runaway-lambda` alarms show **OK** (not "Insufficient data" after a
  heartbeat arrives).
- Billing/Free-Tier page still shows **$0**.

## Alarm count check (stay in the free tier)
Free tier = **10 alarms**. You now have: billing alarm + sensor-offline + runaway-lambda = **3**.
Plenty of headroom.
