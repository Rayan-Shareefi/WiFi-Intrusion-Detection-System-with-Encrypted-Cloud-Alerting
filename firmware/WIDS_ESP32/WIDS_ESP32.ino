/*
 * ============================================================================
 *  WIDS_ESP32.ino  —  the sensor
 * ----------------------------------------------------------------------------
 *  What it does, all day:
 *    1. stays connected to your WiFi and listens to the WiFi's control messages
 *       at the same time (attacks: many "you are disconnected" messages)
 *    2. looks for another access point that uses your network name (evil twin)
 *    3. keeps a list of the devices on your network, with their names
 *    4. tells the cloud every 5 minutes that it is alive, with that list.
 *       The cloud decides what is new and writes the emails.
 *
 *  What it does when something goes wrong:
 *    - WiFi gone      tries again every 10 seconds, turns the radio off and on
 *                     after 4 tries, restarts itself after 30 minutes
 *    - cloud gone     tries again after 5 s, 15 s, 1 min ..., joins the WiFi again,
 *                     turns the radio off and on, restarts itself after 15 minutes
 *                     (when that did not help: every 45 minutes)
 *    - program hangs  the watchdog restarts it after 2 minutes
 *    - unsent alerts  are kept, also over a restart
 *    After every restart the first report says why it restarted.
 *
 *  Files:  wids_core.h  the decisions (tested on a PC, see tests/test_core.cpp)
 *          lan_scan.h   who is on the network
 *          health.h     watchdog, restart reasons, unsent alerts
 *  Setup:  copy secrets.example.h to secrets.h and fill it in.
 *          Libraries: ArduinoJson, PubSubClient.
 *  Serial (115200):  s = status   t = send a test alert   r = learn your access points again
 * ============================================================================
 */
#include "secrets.h"
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <PubSubClient.h>
#include <ArduinoJson.h>
#include <Preferences.h>
#include <esp_wifi.h>
#include "wids_core.h"
#include "health.h"
#include "lan_scan.h"

// ---- Cloud path -------------------------------------------------------------
//  Enabled:   HTTPS to a Lambda Function URL. Every AWS service it uses is
//             always free. Needs LAMBDA_URL + ALERT_BEARER_TOKEN in secrets.h.
//  Disabled:  MQTT with an X.509 certificate to AWS IoT Core (put // in front).
#define USE_HTTPS_INGEST

// ---- Settings ---------------------------------------------------------------
#define COUNTRY              "SA"        // your country's two letters...
#define COUNTRY_CHANNELS     13          // ...and its 2.4 GHz channels (USA and Canada: 11)
#define REPORT_MS            300000UL    // tell the cloud "alive" every 5 minutes
#define TWIN_SCAN_MS         300000UL    // look for copies of the network every 5 minutes
#define LEARN_SCANS          3           // the first scans ever: all access points with our name are ours
#define WIFI_TRY_MS          20000UL     // give one try to join this long
#define WIFI_PAUSE_MS        10000UL     // and listen this long before the next one
#define NO_WIFI_RESTART_MS   1800000UL
#define NO_CLOUD_RESTART_MS  2700000UL
#define SOFTWARE             "2.1"

enum Link : uint8_t { LINK_DOWN, LINK_TRYING, LINK_UP };
enum Sent : uint8_t { SENT_OK, SENT_REFUSED, SENT_FAILED };

SET_LOOP_TASK_STACK_SIZE(16 * 1024);     // encryption needs a lot; 8 KB was the default

WiFiClientSecure  g_net;
PubSubClient      g_mqtt(g_net);         // only used without USE_HTTPS_INGEST
Preferences       g_flash;
wids::AttackMeter g_meter;               // filled by the WiFi task, read by loop()
wids::TwinWatch   g_twins;
LanScan           g_lan;
portMUX_TYPE      g_lock = portMUX_INITIALIZER_UNLOCKED;

// ---- State --------------------------------------------------------------------
Link      g_link = LINK_DOWN;
uint8_t   g_home[6] = {0};               // our access point
int       g_homeChannel = 0;
uint64_t  g_linkSince = 0, g_nextTry = 0, g_lostAt = 0;
uint32_t  g_tries = 0, g_joins = 0, g_offWifiS = 0;
volatile bool g_joinHeard = false;       // somebody asked our router to let them in

bool      g_scanning = false;
uint64_t  g_nextScan = 0;
uint32_t  g_scanNo = 0;
int       g_learn = 0;

uint64_t  g_reportAt = 0, g_lastReport = 0, g_cloudNext = 0, g_cloudOk = 0;
uint32_t  g_fails = 0, g_failsTotal = 0;
uint32_t  g_failsInRow = 0;              // like g_fails, but a new WiFi connection does not reset it
bool      g_greeted = false;             // the first report after a start was delivered
uint32_t  g_sweepsTold = 0;

// ---------------------------------------------------------------------------
//  Listening. The WiFi task calls this for every control message on our channel,
//  so it only sorts and counts. Nothing here may wait.
// ---------------------------------------------------------------------------
void onFrame(void *buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;
  const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *)buf;
  if (pkt->rx_ctrl.sig_len < 24) return;               // shorter than a header: do not read it
  const uint8_t *p = pkt->payload;
  if (p[0] == 0xC0 || p[0] == 0xA0) {                  // deauth, disassoc: "you are disconnected"
    wids::Goodbye g;
    memcpy(g.to, p + 4, 6);
    memcpy(g.from, p + 10, 6);
    memcpy(g.network, p + 16, 6);
    g.seq = (uint16_t)((p[22] | (p[23] << 8)) >> 4);
    g.repeat = (p[1] & 0x08) != 0;
    g.rssi = (int8_t)pkt->rx_ctrl.rssi;
    uint64_t now = nowMs();
    portENTER_CRITICAL(&g_lock);
    g_meter.note(g, now);
    portEXIT_CRITICAL(&g_lock);
  } else if (p[0] == 0x00 || p[0] == 0x20) {           // a device asks to be let in
    if (memcmp(p + 4, g_home, 6) == 0) g_joinHeard = true;
  }
}

void listen(bool on) {
  if (!on) { esp_wifi_set_promiscuous(false); return; }
  wifi_promiscuous_filter_t only = {};
  only.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT;
  esp_wifi_set_promiscuous_filter(&only);
  esp_wifi_set_promiscuous_rx_cb(&onFrame);
  esp_err_t err = esp_wifi_set_promiscuous(true);
  if (err != ESP_OK) Serial.printf("[LISTEN] could not start: %s\n", esp_err_to_name(err));
}

void checkAttacks(uint64_t now) {
  wids::Attack a;
  portENTER_CRITICAL(&g_lock);
  bool begins = g_meter.judge(now, a);
  portEXIT_CRITICAL(&g_lock);
  if (!begins) return;
  Note *n = newNote(NOTE_ATTACK);
  memcpy(n->mac, a.network, 6);
  memcpy(n->target, a.target, 6);
  n->count = a.messages;
  n->seconds = a.seconds;
  n->rssi = (int8_t)a.rssi;
  n->routerRssi = g_link == LINK_UP ? WiFi.RSSI() : 0;
  n->channel = (uint8_t)g_homeChannel;
  boxSave();
  Serial.printf("[ATTACK] %u \"disconnect\" messages in our router's name in %u s\n", (unsigned)a.messages, (unsigned)a.seconds);
}

// ---------------------------------------------------------------------------
//  Staying on the WiFi
// ---------------------------------------------------------------------------
void radioOn() {
  WiFi.persistent(false);
  WiFi.setAutoReconnect(false);                        // we do that ourselves, below
  WiFi.setHostname("WIDS-sensor");
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);                                // a sleeping radio hears nothing
  WiFi.setScanMethod(WIFI_ALL_CHANNEL_SCAN);           // with several access points: join the strongest

  // Without this the chip assumes channels 1 to 11, and a router on 12 or 13 is out of reach
  // for everything but the connection itself.
  wifi_country_t where = {};
  strlcpy(where.cc, COUNTRY, sizeof(where.cc));
  where.schan = 1;
  where.nchan = COUNTRY_CHANNELS;
  where.max_tx_power = 20;
  where.policy = WIFI_COUNTRY_POLICY_AUTO;
  esp_err_t err = esp_wifi_set_country(&where);
  if (err != ESP_OK) Serial.printf("[WIFI] country not accepted: %s\n", esp_err_to_name(err));

  if (strcmp(g_boot.reason, "weak_power") == 0) WiFi.setTxPower(WIFI_POWER_11dBm);   // draw less power
}

void restartRadio() {
  Serial.println("[WIFI] turning the radio off and on");
  WiFi.mode(WIFI_OFF);
  delay(500);
  radioOn();
}

void saveTrusted() {
  g_flash.begin("wids", false);
  g_flash.putBytes("our_aps", g_twins.trusted(), (size_t)g_twins.trustedCount() * 6);
  g_flash.end();
}

void shareTrusted() {
  portENTER_CRITICAL(&g_lock);
  g_meter.setHomes(g_twins.trusted(), g_twins.trustedCount());
  portEXIT_CRITICAL(&g_lock);
}

bool online() { return WiFi.STA.connected() && WiFi.STA.hasIP(); }   // WiFi.status() can be out of date

void onJoined(uint64_t now) {
  g_link = LINK_UP;
  g_linkSince = now;
  g_tries = 0;
  if (g_joins++ > 0) g_offWifiS += (uint32_t)((now - g_lostAt) / 1000);
  uint8_t ap[6];
  if (WiFi.BSSID(ap)) memcpy(g_home, ap, 6);
  g_homeChannel = WiFi.channel();
  // It accepted our password, so it belongs to our network. Should somebody else have set it
  // up, the cloud still asks about it: every access point in this list that is new is reported.
  if (g_twins.trust(g_home)) saveTrusted();
  shareTrusted();
  g_lan.open(now, g_boot.safe == 0);
  listen(true);
  g_nextScan = now + 60000;
  g_cloudNext = 0;
  g_fails = 0;
  if (g_cloudOk == 0) g_cloudOk = now;
  g_reportAt = now + 1500;
  char ap_[18];
  wids::macText(g_home, ap_);
  Serial.printf("[WIFI] joined \"%s\": router %s, channel %d, %d dBm, IP %s\n",
                WIFI_SSID, ap_, g_homeChannel, WiFi.RSSI(), WiFi.localIP().toString().c_str());
}

void listenAtHome() {                                  // while not connected
  if (!g_homeChannel) return;
  listen(true);
  esp_err_t err = esp_wifi_set_channel((uint8_t)g_homeChannel, WIFI_SECOND_CHAN_NONE);
  if (err != ESP_OK) Serial.printf("[LISTEN] channel %d not possible: %s\n", g_homeChannel, esp_err_to_name(err));
}

void keepWifi(uint64_t now) {
  if (g_link == LINK_UP) {
    if (online()) return;
    portENTER_CRITICAL(&g_lock);
    bool kicked = g_meter.recent(now) >= 3;
    portEXIT_CRITICAL(&g_lock);
    Serial.printf("[WIFI] connection lost%s\n", kicked ? ", somebody told us to leave: listening first" : ", joining again");
    g_link = LINK_DOWN;
    g_lostAt = now;
    g_nextTry = now + (kicked ? WIFI_PAUSE_MS : 0);    // an attack throws us out too: count it, then come back
    g_lan.close();
    listenAtHome();
  }
  if (g_link == LINK_TRYING) {
    if (online()) { onJoined(now); return; }
    if (now - g_linkSince < WIFI_TRY_MS) return;
    g_tries++;
    Serial.printf("[WIFI] try %u did not work\n", (unsigned)g_tries);
    WiFi.disconnect(false, false, 500);
    g_link = LINK_DOWN;
    g_nextTry = now + WIFI_PAUSE_MS;
    listenAtHome();
    return;
  }
  if (now - g_lostAt > NO_WIFI_RESTART_MS) restartBecause("no_wifi");
  if (now < g_nextTry) return;

  step(STEP_WIFI);
  listen(false);
  if (g_scanning) { esp_wifi_scan_stop(); WiFi.scanDelete(); g_scanning = false; }
  if (g_tries > 0 && g_tries % 4 == 0) restartRadio();
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  g_link = LINK_TRYING;
  g_linkSince = now;
}

// ---------------------------------------------------------------------------
//  Looking for another access point with our name
// ---------------------------------------------------------------------------
const char *lockName(wifi_auth_mode_t m) {
  switch (m) {
    case WIFI_AUTH_OPEN:          return "OPEN";
    case WIFI_AUTH_WEP:           return "WEP";
    case WIFI_AUTH_WPA_PSK:       return "WPA";
    case WIFI_AUTH_WPA2_PSK:      return "WPA2";
    case WIFI_AUTH_WPA_WPA2_PSK:  return "WPA/WPA2";
    case WIFI_AUTH_WPA3_PSK:      return "WPA3";
    case WIFI_AUTH_WPA2_WPA3_PSK: return "WPA2/WPA3";
    default:                      return "other";
  }
}

void finishScan(int found) {
  bool changed = false;
  g_scanNo++;
  for (int i = 0; i < found; i++) {
    uint8_t mac[6];
    if (!WiFi.SSID((uint8_t)i).equals(WIFI_SSID) || !WiFi.BSSID((uint8_t)i, mac)) continue;
    if (g_learn > 0) { changed |= g_twins.trust(mac); continue; }
    if (!g_twins.see(mac, g_scanNo, upSeconds())) continue;
    Note *n = newNote(NOTE_TWIN);
    memcpy(n->mac, mac, 6);
    n->count = 1;
    n->rssi = (int8_t)WiFi.RSSI((uint8_t)i);
    n->routerRssi = (int8_t)WiFi.RSSI();
    n->channel = (uint8_t)WiFi.channel((uint8_t)i);
    strlcpy(n->lock, lockName(WiFi.encryptionType((uint8_t)i)), sizeof(n->lock));
    boxSave();
    char text[18];
    wids::macText(mac, text);
    Serial.printf("[TWIN] another access point uses our name: %s, channel %u, %s\n", text, n->channel, n->lock);
  }
  if (g_learn > 0 && found >= 0 && --g_learn == 0) Serial.printf("[TWIN] learned %d access point(s) of ours\n", g_twins.trustedCount());
  if (changed) { saveTrusted(); shareTrusted(); }
}

void lookForTwins(uint64_t now) {
  if (g_scanning) {
    int found = WiFi.scanComplete();
    if (found == WIFI_SCAN_RUNNING) return;
    g_scanning = false;
    finishScan(found);
    WiFi.scanDelete();
    listen(true);
    g_nextScan = now + (g_learn > 0 ? 20000UL : TWIN_SCAN_MS);
    return;
  }
  // Scanning means leaving our channel for two seconds, so more important things go first.
  if (g_link != LINK_UP || now < g_nextScan || g_meter.underAttack() || oldestNote()) return;
  step(STEP_SCAN);
  listen(false);
  g_scanning = WiFi.scanNetworks(true, false, false, 120, 0, WIFI_SSID) == WIFI_SCAN_RUNNING;
  if (!g_scanning) { listen(true); g_nextScan = now + TWIN_SCAN_MS; }
}

// ---------------------------------------------------------------------------
//  Telling the cloud
// ---------------------------------------------------------------------------
void prepareCloud() {
  g_net.setCACert(AWS_CERT_CA);                        // proves that it really is AWS we talk to
  g_net.setHandshakeTimeout(20);                       // seconds; the default is two minutes
#ifndef USE_HTTPS_INGEST
  g_net.setCertificate(AWS_CERT_CRT);
  g_net.setPrivateKey(AWS_CERT_PRIVATE);
  g_mqtt.setServer(AWS_IOT_ENDPOINT, 8883);
  g_mqtt.setBufferSize(12 * 1024);
#endif
}

#ifdef USE_HTTPS_INGEST
// Write down why it failed, so the next report can tell.
void noteFailure(int code) {
  feedWatchdog();                                      // the address question below can take a while
  char text[8];
  int tls = g_net.lastError(text, sizeof(text));
  String host = String(LAMBDA_URL).substring(8);       // without https://
  host = host.substring(0, host.indexOf('/') < 0 ? host.length() : host.indexOf('/'));
  IPAddress ip;
  if (code > 0) setTrouble("answer", code);
  else if (!roomToSend()) setTrouble("memory");
  else if (code != HTTPC_ERROR_CONNECTION_REFUSED) setTrouble("http", code);
  else if (!WiFi.hostByName(host.c_str(), ip)) setTrouble("address");
  else if (tls < -1) setTrouble("encryption", tls);
  else setTrouble("connection");
  Serial.printf("[CLOUD] reason: %s\n", g_box.trouble);
}
#endif

Sent sendJson(const String &body) {
#ifdef USE_HTTPS_INGEST
  HTTPClient https;
  https.setReuse(false);
  https.setConnectTimeout(10000);
  https.setTimeout(20000);                             // the Lambda has 15 s, so it always finishes first
  if (!https.begin(g_net, LAMBDA_URL)) return SENT_FAILED;
  https.addHeader("Content-Type", "application/json");
  https.addHeader("Authorization", String("Bearer ") + ALERT_BEARER_TOKEN);
  int code = https.POST((uint8_t *)body.c_str(), body.length());
  // The alert Lambda answers with a very short text. A whole web page means the
  // address in secrets.h is the dashboard's, where alerts would silently vanish.
  bool wrongPlace = code == 200 && https.getSize() > 200;
  https.end();
  if (code >= 200 && code < 300 && !wrongPlace) return SENT_OK;
  if (wrongPlace) Serial.println("[CLOUD] LAMBDA_URL in secrets.h is the dashboard's address, not the alert handler's");
  else if (code == 401 || code == 403) Serial.println("[CLOUD] refused: ALERT_BEARER_TOKEN and the Lambda's INGEST_TOKEN differ");
  else Serial.printf("[CLOUD] failed: %d %s\n", code, code < 0 ? HTTPClient::errorToString(code).c_str() : "");
  if (wrongPlace || code == 401 || code == 403) return SENT_REFUSED;
  noteFailure(code);
  return SENT_FAILED;
#else
  if (!g_mqtt.connected() && !g_mqtt.connect(AWS_THING_NAME)) {
    Serial.printf("[CLOUD] no MQTT connection (state %d)\n", g_mqtt.state());
    setTrouble("connection");
    return SENT_FAILED;
  }
  bool ok = g_mqtt.publish(AWS_TOPIC_ALERTS, (const uint8_t *)body.c_str(), body.length());
  g_mqtt.loop();
  g_mqtt.disconnect();
  return ok ? SENT_OK : SENT_FAILED;
#endif
}

void putMac(JsonVariant to, const uint8_t *mac) {
  char text[18];
  wids::macText(mac, text);
  to.set(String(text));
}
void putText(JsonObject o, const char *key, const char *text) { if (text[0]) o[key] = String(text); }

String asText(const JsonDocument &d) {                 // in one piece, so the memory stays tidy
  String out;
  out.reserve(measureJson(d) + 1);
  serializeJson(d, out);
  return out;
}

void addBasics(JsonDocument &d, const char *event) {
  d["device"] = AWS_THING_NAME;
  d["event"] = event;
  d["v"] = 2;
  d["missed"] = g_box.lost;
}

String noteJson(const Note &n) {
  JsonDocument d;
  addBasics(d, n.kind == NOTE_ATTACK ? "deauth_flood" : n.kind == NOTE_TWIN ? "evil_twin" : "test_trigger");
  putMac(d["mac"].to<JsonVariant>(), n.mac);
  if (n.kind == NOTE_ATTACK) putMac(d["target"].to<JsonVariant>(), n.target);
  d["count"] = n.count;
  d["secs"] = n.seconds;
  d["rssi"] = n.rssi;
  d["router_rssi"] = n.routerRssi;
  d["channel"] = n.channel;
  if (n.lock[0]) d["enc"] = String(n.lock);
  d["age"] = slowSeconds() - n.at;                     // "this long ago": works without knowing the time
  return asText(d);
}

String reportJson() {
  JsonDocument d;
  uint32_t up = upSeconds();
  addBasics(d, g_greeted ? "heartbeat" : "device_online");
  putMac(d["mac"].to<JsonVariant>(), g_home);
  if (WiFi.channel()) g_homeChannel = WiFi.channel();  // routers move to another channel by themselves
  d["rssi"] = WiFi.RSSI();
  d["channel"] = g_homeChannel;
  d["sw"] = SOFTWARE;
  d["up"] = up;
  d["boot"] = String(g_boot.reason);
  d["restarts"] = g_box.restarts;
  if (!g_greeted) {                                    // the story of the last stop, once
    putText(d.as<JsonObject>(), "step", g_boot.step);
    d["ran"] = g_boot.ranFor;
    describeCrash(d);
  }
  putText(d.as<JsonObject>(), "why", g_box.trouble);   // the last failed upload, also from before a restart
  d["safe"] = g_boot.safe;
  d["rejoins"] = g_joins > 0 ? g_joins - 1 : 0;
  d["offwifi"] = g_offWifiS;
  d["fails"] = g_failsTotal;
  d["heap"] = esp_get_free_heap_size();
  d["block"] = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);

  JsonArray aps = d["aps"].to<JsonArray>();
  for (int i = 0; i < g_twins.trustedCount(); i++) putMac(aps.add<JsonVariant>(), g_twins.trusted()[i]);

  uint8_t near[6], own[6];
  portENTER_CRITICAL(&g_lock);
  uint32_t nearby = g_meter.takeNearby(near);
  portEXIT_CRITICAL(&g_lock);
  if (nearby) { putMac(d["near"]["mac"].to<JsonVariant>(), near); d["near"]["n"] = nearby; }

  WiFi.macAddress(own);
  putMac(d["self"]["mac"].to<JsonVariant>(), own);
  d["self"]["ip"] = WiFi.localIP().toString();
  d["gw"] = IPAddress(g_lan.gateway()).toString();
  d["sweeps"] = g_lan.sweeps;                          // 0 = the list below is not complete yet
  JsonArray list = d["hosts"].to<JsonArray>();
  for (int i = 0; i < wids::HostTable::SIZE; i++) {
    const wids::Host *h = g_lan.hosts.at(i);
    if (!h || !wids::HostTable::present(*h, up)) continue;
    JsonObject o = list.add<JsonObject>();
    putMac(o["m"].to<JsonVariant>(), h->mac);
    if (h->ip) o["i"] = IPAddress(h->ip).toString();
    o["s"] = up - h->last;                             // seconds since it last answered
    if (h->joined) o["j"] = up - h->joined;            // seconds since it joined the network
    putText(o, "dn", h->dhcpName);
    putText(o, "dv", h->dhcpMaker);
    putText(o, "do", h->dhcpAsk);
    putText(o, "wn", h->winName);
    putText(o, "mt", h->mdnsType);
    putText(o, "mn", h->mdnsName);
    putText(o, "mm", h->mdnsModel);
    putText(o, "us", h->upnpServer);
    putText(o, "ut", h->upnpType);
  }
  return asText(d);
}

void talkToCloud(uint64_t now) {
  if (g_link != LINK_UP || g_scanning) return;
  if (now - g_cloudOk > NO_CLOUD_RESTART_MS) { g_box.vain++; restartBecause("no_cloud"); }   // the WiFi kept coming and going

  if (g_lan.arrived) {                                 // somebody came: tell soon, with their name
    g_lan.arrived = false;
    uint64_t at = now + 9000 > g_lastReport + 20000 ? now + 9000 : g_lastReport + 20000;
    if (at < g_reportAt) g_reportAt = at;
  }
  if (g_sweepsTold == 0 && g_lan.sweeps > 0 && g_greeted) { g_sweepsTold = 1; if (now + 3000 < g_reportAt) g_reportAt = now + 3000; }

  Note *n = oldestNote();
  if (now < g_cloudNext || (!n && now < g_reportAt)) return;
  step(STEP_SEND);
  String body = n ? noteJson(*n) : reportJson();
  Sent sent = sendJson(body);
  feedWatchdog();
  now = nowMs();
  Serial.printf("[CLOUD] %s (%u bytes): %s\n", n ? "alert" : "report", (unsigned)body.length(), sent == SENT_OK ? "delivered" : "NOT delivered");
  if (sent != SENT_FAILED) {                           // somebody answered, so the way is open
    g_cloudOk = now;
    g_failsInRow = 0;
    if (g_box.vain) { g_box.vain = 0; boxSave(); }
  }
  if (sent == SENT_OK) {
    g_fails = 0;
    g_cloudNext = now + 1000;
    if (n) { n->kind = NOTE_NONE; boxSave(); }
    else {
      g_lastReport = now;
      g_reportAt = now + REPORT_MS;
      if (!g_greeted) { g_greeted = true; crashDelivered(); }
    }
    return;
  }
  g_fails++;
  g_failsTotal++;
  g_cloudNext = now + wids::retryDelayMs(g_fails);
  if (sent != SENT_FAILED) return;
  switch (wids::cloudRepair((uint32_t)(now - g_cloudOk), ++g_failsInRow, g_box.vain)) {
    case wids::REPAIR_REJOIN:                          // perhaps only the WiFi thinks it is fine
      Serial.println("[CLOUD] still no answer, joining the WiFi again");
      WiFi.disconnect(false, false, 1000);
      break;
    case wids::REPAIR_RADIO:
      listen(false);
      restartRadio();                                  // keepWifi() then joins again
      break;
    case wids::REPAIR_RESTART:
      g_box.vain++;
      restartBecause("no_cloud");
    case wids::REPAIR_NONE:
      break;
  }
}

// ---------------------------------------------------------------------------
//  Serial monitor
// ---------------------------------------------------------------------------
void printStatus() {
  uint32_t up = upSeconds();
  Serial.printf("[STATUS] up %u min | WiFi %s ch %d %d dBm | %d device(s) | %d access point(s) of ours | memory %u KB, largest piece %u KB | last answer from the cloud %u s ago | last start: %s\n",
                (unsigned)(up / 60), g_link == LINK_UP ? "ok" : "DOWN", g_homeChannel, g_link == LINK_UP ? WiFi.RSSI() : 0,
                g_lan.hosts.countPresent(up), g_twins.trustedCount(), (unsigned)(esp_get_free_heap_size() / 1024),
                (unsigned)(heap_caps_get_largest_free_block(MALLOC_CAP_8BIT) / 1024), (unsigned)((nowMs() - g_cloudOk) / 1000), g_boot.reason);
}

void printDevices() {
  uint32_t up = upSeconds();
  for (int i = 0; i < wids::HostTable::SIZE; i++) {
    const wids::Host *h = g_lan.hosts.at(i);
    if (!h || !wids::HostTable::present(*h, up)) continue;
    char mac[18];
    wids::macText(h->mac, mac);
    Serial.printf("   %-15s %s  heard %3u s ago  %s %s %s %s %s\n", IPAddress(h->ip).toString().c_str(), mac, (unsigned)(up - h->last),
                  h->dhcpName, h->dhcpMaker, h->winName, h->mdnsName, h->upnpServer);
  }
}

void readSerial(uint64_t now) {
  if (!Serial.available()) return;
  int c = Serial.read();
  if (c == 's' || c == 'S') { printStatus(); printDevices(); }
  if (c == 't' || c == 'T') {
    Note *n = newNote(NOTE_TEST);
    memcpy(n->mac, g_home, 6);
    n->channel = (uint8_t)g_homeChannel;
    boxSave();
    Serial.println("[TEST] test alert queued");
  }
  if (c == 'r' || c == 'R') {
    g_twins.clear();
    if (g_homeChannel) g_twins.trust(g_home);
    saveTrusted();
    shareTrusted();
    g_learn = LEARN_SCANS;
    g_nextScan = now;
    Serial.println("[TWIN] learning our access points again");
  }
}

// ---------------------------------------------------------------------------
void setup() {
  Serial.begin(115200);
  delay(300);
  healthBegin();
  Serial.printf("\n=== WIDS sensor %s ===\n[HEALTH] last start: %s%s%s%s\n", SOFTWARE, g_boot.reason,
                g_boot.step[0] ? ", it was busy with: " : "", g_boot.step, g_boot.crashRecord ? " (there is a crash record)" : "");
  if (g_boot.safe) Serial.println("[HEALTH] it crashed several times in a row, so the extras stay off this time");

  uint8_t saved[wids::AttackMeter::HOMES][6];
  g_flash.begin("wids", true);
  size_t n = g_flash.isKey("our_aps") ? g_flash.getBytes("our_aps", saved, sizeof(saved)) / 6 : 0;
  g_flash.end();
  for (size_t i = 0; i < n; i++) g_twins.trust(saved[i]);
  g_learn = n ? 0 : LEARN_SCANS;
  shareTrusted();

  prepareCloud();
  radioOn();
}

void loop() {
  uint64_t now = nowMs();
  feedWatchdog();
  step(STEP_LISTEN);
  readSerial(now);
  keepWifi(now);
  checkAttacks(now);
  if (g_joinHeard) { g_joinHeard = false; g_lan.lookSoon(now); }
  if (g_boot.safe < 2 && g_link == LINK_UP) g_lan.tick(now);
  lookForTwins(now);
  talkToCloud(now);
  healthTick();

  static uint64_t nextStatus = 30000;
  if (now >= nextStatus) { nextStatus = now + 60000; printStatus(); }
  step(STEP_LISTEN);
  delay(5);
}
