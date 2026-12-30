# WiFi Intrusion Detection System

An ESP32 chip that watches a Wi-Fi network for attacks and sends an encrypted alert to a phone
through AWS, within seconds. It runs on the AWS free tier, so it costs $0 a month.

**Live demo: [wids-demo.vercel.app](https://wids-demo.vercel.app)** (the real app with made-up devices)

<p align="center">
  <img src="docs/media/demo.gif" width="720"
       alt="Animation: the ESP32 detects an attack, sends an encrypted alert through AWS, and a notification appears on a phone">
</p>

## What it does

I built it to watch my own home network. It warns about three things:

- Someone knocking devices off the Wi-Fi (a deauthentication attack).
- A fake copy of the network with the same name (an evil-twin access point).
- A device the system has never seen before joining the network.

Each alert goes to an email and to a dashboard that works on a computer and on an iPhone. It says what
happened, whether it is bad, and what to do about it ([all alerts](docs/ALERTS.md)).

The dashboard also shows which devices are connected right now and what each one most likely is, with
the reason ("PlayStation, because it is made by Sony Interactive Entertainment"). I can give every
device a name, and the name stays. For a device I do not recognise, it shows at which hours of the last
week it was connected, which helps to find out whose it is.

<p align="center">
  <img src="docs/media/dashboard.png" width="820"
       alt="The dashboard: sensor online, 5 alerts, 7 of 10 devices connected, the three newest alerts (new device joined, deauthentication flood, evil-twin access point), the router and the sensor">
</p>

## How it works

<p align="center"><img src="docs/architecture.svg" width="900" alt="Architecture: ESP32 sensor, AWS IoT Core, Lambda, SNS email, DynamoDB, dashboard"></p>

- The ESP32 is a normal member of the Wi-Fi and listens to the Wi-Fi management frames on the same
  channel at the same time. On most WPA2 networks these frames are not encrypted. Only frames in the name
  of my own router count, so a busy neighbourhood does not cause alarms.
- Every five minutes it asks the network who is there (ARP), and it reads the names that devices tell
  the network about themselves (DHCP, NetBIOS, mDNS, UPnP).
- It reports to an AWS Lambda function over HTTPS. One line in the sketch switches to MQTT with mutual
  TLS and an X.509 certificate of its own, through AWS IoT Core.
- The Lambda function decides what is worth an email (Amazon SNS) and keeps the records (DynamoDB). A
  second one serves the token-protected dashboard.
- When the Wi-Fi or the cloud is gone, or the program hangs, the sensor recovers by itself and says
  afterwards what the reason was. When it is silent for more than 30 minutes, AWS sends an email.
- Everything on AWS is serverless and inside the free tier. Each part may only do its one job
  (least-privilege IAM). The full threat model is in [docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md).

## Build your own

You need an ESP32-WROOM-32, a USB data cable and a free AWS account.

| Step | Guide |
|---|---|
| Make sure AWS cannot charge you | [docs/COST-SAFETY.md](docs/COST-SAFETY.md) |
| Build it step by step | [docs/SETUP.md](docs/SETUP.md) |
| Device certificate and policy | [cloud/aws-iot-setup.md](cloud/aws-iot-setup.md) |
| Email alerts | [cloud/cloud-alerting-setup.md](cloud/cloud-alerting-setup.md) |
| Dashboard app | [docs/DASHBOARD-APP.md](docs/DASHBOARD-APP.md) |
| Hardening and the sensor-offline alarm | [docs/HARDENING.md](docs/HARDENING.md) |
| Update from the first version | [docs/UPDATE.md](docs/UPDATE.md) |

Your Wi-Fi details and the device keys go in `firmware/WIDS_ESP32/secrets.h`, which git ignores.
Copy `secrets.example.h` to start.

The tests need no board and no AWS account:

```
python -m unittest discover -s tests
```

## Limits

- It sees attacks on 2.4 GHz only, on the channel of your own router. The device list also covers 5 GHz
  and cable.
- Looking for fake access points means visiting the other channels. For those two seconds every five
  minutes it does not listen.
- Networks with Protected Management Frames (WPA3, 802.11w) already block the classic
  deauthentication attack, so there is less to detect.
- A router that restarts sends the same "disconnect" messages as an attacker. When they arrive about as
  strong as the router's own signal, the dashboard lists them but there is no email. An attacker with about
  the same signal strength causes no email either, so the sensor belongs close to the router.
- Phones make up their Wi-Fi address (MAC randomization): a different one for every network name, and some
  change it every few weeks. The system recognises such a phone and keeps it as one device: at once when the
  phone tells its name or changes the address while it is at home, otherwise after three to seven days or
  with one tap in the dashboard. Two phones that look exactly the same can still be mixed up.
- "What is it?" is an answer with a reason, not a certainty. A device that says nothing about itself
  stays "not identified" until you name it.
- It never blocks anybody. It tells you who is there, and the router decides who gets in. If somebody should
  not be there, change the Wi-Fi password.

## Use it on your own network only

It never attacks. It listens, and it asks the devices in its own network who they are. If you test it by
sending attack frames, do that only against equipment you own.

## License

[MIT](LICENSE)
