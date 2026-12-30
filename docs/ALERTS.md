# What every alert means

Every email has the same three parts: what happened, is it bad, and what to do. Tapping an alert in
the app shows the same text. This page is the overview.

The same thing is mailed at most once in 24 hours, however often it happens. The app counts the rest.

## By email and in the app

An alert has the same name in the email and in the app.

| Alert | What it means | What to do |
|---|---|---|
| **Deauthentication flood**<br>(or Disassociation flood) | Many "you are disconnected" messages in the name of your own router. When most likely the router itself sent them, only the app shows it and there is no email. | WiFi works normally? Nothing urgent. Keeps dropping? See [below](#deauthentication-flood). |
| **Evil-twin access point** | Another access point uses your WiFi name. It was seen in two searches in a row, and it is not one of yours. | A new extender or router of your own: tap "This is mine" in the app. Otherwise do not connect to a network with your name that has no password. |
| **New access point** | The sensor is connected through a router or extender it never used before, and that one accepts your WiFi password. | New router or extender? Fine. Otherwise change the WiFi password. |
| **New device joined** | A device that is not on your list is connected. The email says what it most likely is, and why. | You know it: give it a name in the app. It is a device you already have, under a new address: choose "Same device as" ([why that happens](#a-phone-with-a-new-address)). Nobody knows it: see [below](#somebody-should-not-be-on-your-wifi). |
| **Test alert** | You typed `t` in the serial monitor. | Nothing. |
| **Unknown address asked to join** | Only with the first sensor program, which could not see whether the router said yes. | Look at "Devices" in the app: only the green ones are connected. Then [update the sensor](UPDATE.md). |

## Only by email

| Email | What it means | What to do |
|---|---|---|
| **The sensor is back online** | It was silent for more than 30 minutes. The email says how long and why. | Depends on the reason: weak power means another charger or cable, no WiFi means looking at the router or moving the sensor closer to it. |
| **ALARM: "wids-sensor-offline"** (from AWS itself) | No report from the sensor for more than 30 minutes. | Internet at home down? It comes back by itself. Otherwise check the plug and the cable, then unplug the sensor for 10 seconds. |
| **These devices are on your WiFi** | The list of everything the sensor found. It is sent once: a day after the start, or a day after you cleared the device list. | Give the devices their names in the app. |

## Deauthentication flood

WiFi has a message that means "you are disconnected". A router sends it when it restarts or when a
phone leaves. On most home networks this message is not protected, so anybody nearby can send it in
your router's name. A few of them are normal. Hundreds within seconds throw every device off the
WiFi, and that is the attack. It does not let anybody into your network, but it is annoying, and some
people use it as the first step of guessing a WiFi password.

The sensor counts these messages for 5 seconds at a time. It only raises the alarm when there are at
least 100 different ones in 5 seconds, or at least 30 in two out of three such periods.

**Your router, or somebody else?** A router that restarts, installs an update or resets its WiFi can send
just as many. So the system compares how strong the messages arrive with your router's own signal:

| The messages arrive | Most likely sent by | Email | In the app |
|---|---|---|---|
| about as strong as the router (less than 12 dB apart) | the router itself | no | blue, "most likely your router itself" |
| clearly weaker or stronger | another machine that pretends to be your router | yes | red |
| and there is nothing to compare them with | not clear | yes | red |

The signal is a good hint, but no proof. Somebody whose signal reaches the sensor about as strong looks like
the router too, and then only the app shows it. Keep the sensor one to five metres from the router: the
router is then so strong that hardly anybody else can match it.

What helps against an attack, in this order:

1. Restart the router.
2. Switch on **WPA3**, **WPA2/WPA3** or **Protected Management Frames** in the router, if it has
   them. Devices then ignore the fake messages.
3. Use 5 GHz WiFi or a cable for important things.
4. Use a WiFi password of at least 12 characters.

**Why the first version sent so many of these.** It already called 20 messages in 5 seconds an attack,
and it counted every repeat. When a phone falls asleep, leaves the house or changes to mobile data, the
router can tell it "you are disconnected", and it repeats that when the phone does not answer. A few of
those together were enough for an alert. It also counted messages of other networks that were meant for
"everybody". The address in such an email belongs to the last message it counted, so it is usually your
own router. Version 2.0 leaves out the repeats, ignores other networks and needs far more messages.

## Somebody should not be on your WiFi

The sensor and the app never block anybody. They only tell you who is there; the router decides who gets
in. So change the WiFi password in the router. After that, only devices that get the new password from
you can connect.

The sensor needs the new password too: write it into `secrets.h` and upload the sketch again.

## A phone with a new address

A phone does not tell its real WiFi address. It makes one up for every WiFi name, so on a router with one
name for 2.4 GHz and one for 5 GHz the same phone has two. Some phones also change it every few weeks, and a
reset or "forget this network" can give them a new one too. To the router it then looks like a device that was
never there before.

The system keeps such a phone as one entry. How fast that works depends on what it can see:

| What the phone does | What happens |
|---|---|
| It tells a name of its own ("Dads-S23") | It is recognised at once, without an email. |
| It only says what it is ("iPhone"), and the new address appears within three minutes after the old one fell silent | The same. The email waits for up to 20 minutes, until it is clear that the old address stays silent. |
| It only says what it is, and comes home with a new address | Nobody saw the change, so it could also be a visitor. You get the email, with "Perhaps: Dad's phone, back with a new address". In the app, one tap on "Yes, the same device" joins the two. Without the tap the app usually does it after three days, or after a week if the phone was away for longer than it usually is. |

It is a conclusion, not a proof. Two iPhones of the same kind look exactly alike, so the app can take one for
the other. As soon as both are connected at the same time it knows that they are two, separates them, and sends
the email about the new one if there was none. It does not guess whose name belongs to a new address when more
than one phone could be meant, and it cannot recognise a phone when the sensor missed what it said while it
joined. You can always correct it: tap the device, then "Not the same" or "Same device as".

Computers, TVs and consoles normally use their real address, and that one does not change. Two real addresses
are never joined without you, because anybody can give a computer any name.

How well does it work? `python tools/simulate_home.py` lets a made-up family live for 20 days: six phones that use
15 addresses, and some visitors. At the end the app has six entries for the six phones. Before this was added it
had 13.

## Things that do not cause an email

- A few "disconnect" messages of your own router, and all those of other networks.
- Many of them that are about as strong as your router's own signal. The app lists them.
- A phone that the system recognises under its [new address](#a-phone-with-a-new-address).
- A device that is already on your list, whenever it comes and goes.
- New devices on the first day, and in the 24 hours after you cleared the device list. They are in the
  email with the complete list.
- Access points of your own router or extender that the sensor saw in its first three searches.
