// ============================================================================
//  test_core.cpp  —  checks the sensor's decisions on a PC, without the board
// ----------------------------------------------------------------------------
//  It includes the same file the ESP32 runs: firmware/WIDS_ESP32/wids_core.h
//
//    g++ -std=gnu++17 -O1 -Wall -Wextra -static tests/test_core.cpp -o test_core
//    ./test_core
//
//  The last part feeds broken and random packets to every reader. Each packet
//  sits right before a forbidden memory page (on Windows), so reading even one
//  byte too far stops the program.
// ============================================================================
#include "../firmware/WIDS_ESP32/wids_core.h"
#include <stdlib.h>
#include <string>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#endif

using namespace wids;
typedef std::vector<uint8_t> Bytes;

static int g_failed = 0, g_checks = 0;
#define CHECK(what, ok) do { g_checks++; if (!(ok)) { g_failed++; printf("FAILED  line %d: %s\n", __LINE__, what); } } while (0)
#define SECTION(name) printf("- %s\n", name)

// Made-up addresses.
static const uint8_t ROUTER[6]    = {0x60, 0x11, 0x22, 0x33, 0x44, 0x55};
static const uint8_t EXTENDER[6]  = {0x60, 0x11, 0x22, 0x99, 0x88, 0x77};
static const uint8_t NEIGHBOUR[6] = {0x82, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
static const uint8_t PHONE[6]     = {0x2A, 0x01, 0x02, 0x03, 0x04, 0x05};
static const uint8_t LAPTOP[6]    = {0x38, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E};
static const uint8_t EVERYONE[6]  = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

static uint16_t g_seq = 0;
static Goodbye goodbye(const uint8_t *from, const uint8_t *to, const uint8_t *network, int rssi = -57) {
  Goodbye g;
  memcpy(g.from, from, 6); memcpy(g.to, to, 6); memcpy(g.network, network, 6);
  g.seq = (uint16_t)(++g_seq & 0x0FFF); g.repeat = false; g.rssi = (int8_t)rssi;
  return g;
}

struct House {
  AttackMeter meter;
  uint64_t now = 1000000;
  int alerts = 0;
  Attack attack;
  House() { uint8_t mine[2][6]; memcpy(mine[0], ROUTER, 6); memcpy(mine[1], EXTENDER, 6); meter.setHomes(mine, 2); look(); }
  void look() { Attack a; if (meter.judge(now, a)) { alerts++; attack = a; } }
  void wait(uint32_t ms) { while (ms) { uint32_t s = ms < 250 ? ms : 250; now += s; ms -= s; look(); } }
  void send(const Goodbye &g, int times, uint32_t gapMs) {
    for (int i = 0; i < times; i++) { Goodbye c = g; c.seq = (uint16_t)(++g_seq & 0x0FFF); meter.note(c, now); wait(gapMs); }
  }
};

static void testAttacks() {
  SECTION("another network says goodbye to everybody, 24 times (the false alarm from December)");
  { House h;
    for (int day = 0; day < 6; day++) { h.send(goodbye(NEIGHBOUR, EVERYONE, NEIGHBOUR), 24, 100); h.wait(3600000); }
    CHECK("no alert for another network", h.alerts == 0);
    uint8_t who[6];
    CHECK("they are counted as nearby", h.meter.takeNearby(who) == 24 * 6);
    CHECK("and we know which network it was", macEq(who, NEIGHBOUR));
    CHECK("the counter starts again", h.meter.takeNearby(who) == 0 && macEmpty(who)); }

  SECTION("a neighbour's network is flooded heavily for a minute");
  { House h; h.send(goodbye(NEIGHBOUR, EVERYONE, NEIGHBOUR), 6000, 10); h.wait(20000);
    CHECK("not our network, no alert", h.alerts == 0); }

  SECTION("one goodbye of our router, sent again 200 times because nobody confirmed it");
  { House h; Goodbye g = goodbye(ROUTER, PHONE, ROUTER);
    h.meter.note(g, h.now); g.repeat = true;
    for (int i = 0; i < 200; i++) { h.meter.note(g, h.now); h.wait(20); }
    h.wait(20000);
    CHECK("one message is one message", h.alerts == 0); }

  SECTION("two phones get their goodbye mixed together, both repeated");
  { House h; Goodbye a = goodbye(ROUTER, PHONE, ROUTER), b = goodbye(ROUTER, LAPTOP, ROUTER);
    h.meter.note(a, h.now); h.meter.note(b, h.now); a.repeat = b.repeat = true;
    for (int i = 0; i < 150; i++) { h.meter.note(a, h.now); h.meter.note(b, h.now); h.wait(20); }
    h.wait(20000);
    CHECK("still no alert", h.alerts == 0); }

  SECTION("normal life: the router restarts, phones come and go");
  { House h;
    for (int i = 0; i < 50; i++) {
      h.send(goodbye(ROUTER, EVERYONE, ROUTER), 12, 50);
      h.send(goodbye(PHONE, ROUTER, ROUTER), 3, 200);
      h.wait(30000);
    }
    CHECK("no alert", h.alerts == 0); }

  SECTION("a real flood");
  { House h; h.send(goodbye(ROUTER, EVERYONE, ROUTER, -40), 900, 10); h.wait(6000);
    CHECK("exactly one alert", h.alerts == 1);
    CHECK("aimed at everyone", h.attack.everyone && macEq(h.attack.target, EVERYONE));
    CHECK("names our router", macEq(h.attack.network, ROUTER));
    CHECK("signal is reported", h.attack.rssi == -40);
    CHECK("enough messages", h.attack.messages >= AttackMeter::BURST);
    h.send(goodbye(ROUTER, EVERYONE, ROUTER), 6000, 50);
    CHECK("the same attack is not reported twice", h.alerts == 1 && h.meter.underAttack());
    h.wait(11 * 60000);
    CHECK("it ends after ten quiet minutes", !h.meter.underAttack());
    h.send(goodbye(ROUTER, EVERYONE, ROUTER), 900, 10); h.wait(6000);
    CHECK("a new attack is a new alert", h.alerts == 2); }

  SECTION("a slow, steady attack on one phone");
  { House h; uint64_t start = h.now;
    while (h.alerts == 0 && h.now - start < 60000) h.send(goodbye(ROUTER, PHONE, ROUTER), 1, 100);
    CHECK("found within 20 seconds", h.alerts == 1 && h.now - start <= 20000);
    CHECK("we know the phone", !h.attack.everyone && macEq(h.attack.target, PHONE)); }

  SECTION("fake messages in the phone's name count too");
  { House h; h.send(goodbye(PHONE, ROUTER, ROUTER), 600, 10); h.wait(6000);
    CHECK("alert", h.alerts == 1);
    CHECK("aimed at that phone", !h.attack.everyone && macEq(h.attack.target, PHONE)); }

  SECTION("an attack on our second access point");
  { House h; h.send(goodbye(EXTENDER, EVERYONE, EXTENDER), 600, 10); h.wait(6000);
    CHECK("alert", h.alerts == 1 && macEq(h.attack.network, EXTENDER)); }

  SECTION("the program was busy sending for 25 seconds during the attack");
  { House h;
    for (int i = 0; i < 600; i++) { h.meter.note(goodbye(ROUTER, EVERYONE, ROUTER), h.now); h.now += 10; }
    h.now += 19000; h.look();
    CHECK("nothing is lost", h.alerts == 1); }

  SECTION("the first messages of an attack throw the sensor itself off the WiFi");
  { House h; CHECK("quiet before", h.meter.recent(h.now) == 0);
    for (int i = 0; i < 4; i++) h.meter.note(goodbye(ROUTER, EVERYONE, ROUTER), h.now);
    CHECK("it notices why", h.meter.recent(h.now) == 4 && h.meter.recent(h.now + 5000) == 4);
    CHECK("and forgets it again", h.meter.recent(h.now + 12000) == 0); }

  SECTION("before the sensor knows its own router it stays quiet");
  { AttackMeter m; Attack a; uint64_t now = 5000; bool alert = false;
    for (int i = 0; i < 500; i++) { m.note(goodbye(ROUTER, EVERYONE, ROUTER), now); now += 20; alert |= m.judge(now, a); }
    CHECK("no alert", !alert); }
}

static void testTwins() {
  SECTION("a second access point with our name");
  TwinWatch t;
  CHECK("learning our router", t.trust(ROUTER) && !t.trust(ROUTER) && t.trustedCount() == 1);
  CHECK("our router is never reported", !t.see(ROUTER, 1, 10) && !t.see(ROUTER, 2, 20));
  CHECK("first sight: wait", !t.see(NEIGHBOUR, 1, 100));
  CHECK("listed twice in one scan is one sight", !t.see(NEIGHBOUR, 1, 100));
  CHECK("second scan: report", t.see(NEIGHBOUR, 2, 400));
  int again = 0;
  for (uint32_t s = 3; s < 200; s++) if (t.see(NEIGHBOUR, s, 400 + s * 300)) again++;
  CHECK("then once a day at most", again == 0);
  CHECK("a day later: report", t.see(NEIGHBOUR, 900, 400 + 86400 + 1));
  t.trust(NEIGHBOUR);
  CHECK("after trusting it: silence", !t.see(NEIGHBOUR, 901, 400 + 3 * 86400));
  for (uint8_t i = 0; i < 40; i++) { uint8_t m[6] = {0x10, 0, 0, 0, 0, i}; t.see(m, 1000 + i, 9000000); t.trust(m); }
  CHECK("lists stay inside their size", t.trustedCount() == AttackMeter::HOMES);
}

static void testHosts() {
  SECTION("who is on the network");
  static HostTable t; bool arrived;
  Host *h = t.touch(PHONE, 0x0100A8C0, 100, &arrived);
  CHECK("a new device arrives", h && arrived && t.countPresent(100) == 1);
  t.touch(PHONE, 0x0200A8C0, 200, &arrived);
  CHECK("same device, new IP: not new", !arrived && t.byMac(PHONE)->ip == 0x0200A8C0);
  CHECK("still here after 14 minutes of sleep", t.countPresent(200 + 14 * 60) == 1);
  CHECK("gone after 16 minutes", t.countPresent(200 + 16 * 60) == 0);
  t.touch(PHONE, 0, 5000, &arrived);
  CHECK("it comes back", arrived && t.byMac(PHONE)->ip == 0x0200A8C0);
  t.touch(LAPTOP, 0x0200A8C0, 6000, &arrived);
  CHECK("an IP belongs to whoever used it last", macEq(t.byIp(0x0200A8C0)->mac, LAPTOP));
  CHECK("broadcast is not a device", t.touch(EVERYONE, 1, 6000, &arrived) == nullptr);
  for (uint32_t i = 0; i < 100; i++) { uint8_t m[6] = {0x10, 0, 0, 0, 1, (uint8_t)i}; t.touch(m, 1000 + i, 7000 + i, nullptr); }
  CHECK("a full table keeps the newest", t.countPresent(7100) == HostTable::SIZE);
  uint8_t newest[6] = {0x10, 0, 0, 0, 1, 99};
  CHECK("the newest is there", t.byMac(newest) != nullptr);
}

// ---- sample packets --------------------------------------------------------
static void put(Bytes &b, const void *d, size_t n) { const uint8_t *p = (const uint8_t *)d; b.insert(b.end(), p, p + n); }
static void option(Bytes &b, uint8_t code, const std::string &v) { b.push_back(code); b.push_back((uint8_t)v.size()); put(b, v.data(), v.size()); }

static Bytes dhcpPacket(const uint8_t *mac, const std::string &name, const std::string &maker) {
  Bytes b(240, 0);
  b[0] = 1; b[1] = 1; b[2] = 6;
  memcpy(&b[28], mac, 6);
  b[236] = 0x63; b[237] = 0x82; b[238] = 0x53; b[239] = 0x63;
  option(b, 53, std::string("\x03", 1));
  option(b, 50, std::string("\xC0\xA8\x01\x92", 4));
  if (name.size()) option(b, 12, name);
  if (maker.size()) option(b, 60, maker);
  option(b, 55, std::string("\x01\x03\x06\x0F\x1A\x1C\x33\x3A\x3B\x2B", 10));
  b.push_back(255);
  return b;
}

static Bytes winNamePacket() {
  Bytes b(12, 0);
  b[2] = 0x84; b[7] = 1; b.push_back(0x20);
  put(b, "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 32); b.push_back(0);
  const uint8_t head[] = {0, 0x21, 0, 1, 0, 0, 0, 0, 0, 101, 3}; put(b, head, sizeof(head));
  put(b, "WORKGROUP      ", 15); b.push_back(0x00); b.push_back(0x84); b.push_back(0);
  put(b, "DAD-LAPTOP     ", 15); b.push_back(0x20); b.push_back(0x04); b.push_back(0);
  put(b, "DAD-LAPTOP     ", 15); b.push_back(0x00); b.push_back(0x04); b.push_back(0);
  put(b, LAPTOP, 6);
  return b;
}

static void label(Bytes &b, const std::string &s) { b.push_back((uint8_t)s.size()); put(b, s.data(), s.size()); }
static void record(Bytes &b, uint16_t type, const Bytes &data) {
  const uint8_t head[] = {(uint8_t)(type >> 8), (uint8_t)type, 0, 1, 0, 0, 0, 120, (uint8_t)(data.size() >> 8), (uint8_t)data.size()};
  put(b, head, sizeof(head)); put(b, data.data(), data.size());
}
static Bytes tvPacket() {                              // a TV with Chromecast built in
  Bytes b(12, 0); b[2] = 0x84; b[7] = 1; b[11] = 1;
  size_t service = b.size();
  label(b, "_googlecast"); label(b, "_tcp"); label(b, "local"); b.push_back(0);
  Bytes who; label(who, "BRAVIA-4K-GB-1234"); who.push_back(0xC0); who.push_back((uint8_t)service);
  record(b, 12, who);
  size_t instance = b.size() - who.size();
  b.push_back((uint8_t)(0xC0 | (instance >> 8))); b.push_back((uint8_t)instance);
  Bytes txt; label(txt, "id=0123456789"); label(txt, "md=BRAVIA 4K GB"); label(txt, "fn=Living Room TV");
  record(b, 16, txt);
  return b;
}

static void testNames() {
  SECTION("a phone asks the router for an address and says its name");
  DhcpNote d; Bytes p = dhcpPacket(PHONE, "Galaxy-S23", "android-dhcp-14");
  CHECK("understood", readDhcp(p.data(), p.size(), d));
  CHECK("name", !strcmp(d.name, "Galaxy-S23"));
  CHECK("system", !strcmp(d.maker, "android-dhcp-14"));
  CHECK("fingerprint", !strcmp(d.ask, "1,3,6,15,26,28,51,58,59,43"));
  CHECK("address", macEq(d.mac, PHONE) && d.type == 3);
  CHECK("wanted IP, in network order", ((uint8_t *)&d.ip)[0] == 192 && ((uint8_t *)&d.ip)[3] == 0x92);
  Bytes evil = dhcpPacket(PHONE, std::string("A\"<b>\n\x01\\") + std::string(200, 'x'), "");
  CHECK("a hostile name is cut and cleaned", readDhcp(evil.data(), evil.size(), d) && strlen(d.name) == 32 && !strchr(d.name, '"') && !strchr(d.name, '\n'));
  Bytes reply = p; reply[0] = 2;
  CHECK("answers of the router are not devices", !readDhcp(reply.data(), reply.size(), d));

  SECTION("a Windows computer says its name");
  char name[17]; Bytes w = winNamePacket();
  CHECK("name, not workgroup", readWinName(w.data(), w.size(), name) && !strcmp(name, "DAD-LAPTOP"));
  uint8_t ask[600];
  CHECK("the question is 50 bytes", buildWinNameAsk(ask, sizeof(ask), 7) == 50 && buildWinNameAsk(ask, 49, 7) == 0);
  CHECK("our own question is not an answer", !readWinName(ask, 50, name));

  SECTION("a TV says what it is");
  MdnsNote m; Bytes t = tvPacket();
  CHECK("understood", readMdns(t.data(), t.size(), m));
  CHECK("service", !strcmp(m.type, "googlecast"));
  CHECK("friendly name wins", !strcmp(m.name, "Living Room TV"));
  CHECK("model", !strcmp(m.model, "BRAVIA 4K GB"));
  size_t q = buildMdnsAsk(ask, sizeof(ask));
  CHECK("the question fits one packet", q > 100 && q < 500);
  CHECK("our own question is not an answer", !readMdns(ask, q, m));
  char list[12] = ""; addWord(list, sizeof(list), "raop"); addWord(list, sizeof(list), "raop"); addWord(list, sizeof(list), "ipp"); addWord(list, sizeof(list), "toolong");
  CHECK("word list: no doubles, no overflow", !strcmp(list, "raop,ipp"));

  SECTION("a TV answers the other way (UPnP)");
  UpnpNote u; std::string s = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nServer: SHP, UPnP/1.0, Samsung UPnP SDK/1.0\r\nST: urn:dial-multiscreen-org:service:dial:1\r\n\r\n";
  CHECK("understood", readUpnp((const uint8_t *)s.data(), s.size(), u));
  CHECK("server", !strcmp(u.server, "SHP, UPnP/1.0, Samsung UPnP SDK/1.0"));
  CHECK("type", !strcmp(u.type, "dial"));
  char out[256];
  for (int i = 0; i < 3; i++) CHECK("question", buildUpnpAsk(out, sizeof(out), i) > 80);

  SECTION("trying again");
  CHECK("0, 5 s, 15 s ... 5 min", retryDelayMs(0) == 0 && retryDelayMs(1) == 5000 && retryDelayMs(2) == 15000 && retryDelayMs(5) == 300000 && retryDelayMs(4000000) == 300000);
}

// ---- the cloud does not answer ------------------------------------------------
struct Outage { uint32_t restartS = 0; int rejoins = 0, radios = 0; };
static Outage silentCloud(uint32_t secondsPerTry, uint32_t vain) {     // the last report arrived at 0, the next is due after 5 min
  Outage o;
  uint32_t t = 300, tries = 0;
  for (uint32_t failures = 1; t < 7200; failures++) {
    t += secondsPerTry;
    Repair r = cloudRepair(t * 1000u, failures, vain);
    if (r == REPAIR_RESTART) { o.restartS = t; return o; }
    if (r == REPAIR_REJOIN || r == REPAIR_RADIO) { r == REPAIR_RADIO ? o.radios++ : o.rejoins++; tries = 0; t += 10; continue; }
    t += retryDelayMs(++tries) / 1000;
  }
  return o;
}

static void testCloud() {
  SECTION("the cloud does not answer");
  for (uint32_t s : {1u, 10u, 30u, 45u}) {
    Outage o = silentCloud(s, 0);
    CHECK("restarts before the offline emails (30 min)", o.restartS >= 900 && o.restartS < 1500);
    CHECK("first tries the gentler ways", o.rejoins >= 1 && o.radios >= 1);
    CHECK("the restart did not help: the next one waits longer", silentCloud(s, 1).restartS >= 2700);
  }
  CHECK("one failure after a long time without WiFi is no reason", cloudRepair(3600000u, 1, 0) == REPAIR_NONE);
  CHECK("nothing failed, nothing to repair", cloudRepair(3600000u, 0, 0) == REPAIR_NONE);
}

// ---- broken and random packets ----------------------------------------------
class Edge {                                           // memory that ends exactly where the packet ends
 public:
  Edge() {
#ifdef _WIN32
    base_ = (uint8_t *)VirtualAlloc(nullptr, 2 * PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old; VirtualProtect(base_ + PAGE, PAGE, PAGE_NOACCESS, &old);
#else
    base_ = (uint8_t *)malloc(PAGE);
#endif
  }
  const uint8_t *place(const uint8_t *d, size_t n) { uint8_t *p = base_ + PAGE - n; memcpy(p, d, n); return p; }
 private:
  static const size_t PAGE = 4096;
  uint8_t *base_;
};

static uint32_t g_rand = 12345;
static uint32_t rnd(uint32_t n) { g_rand ^= g_rand << 13; g_rand ^= g_rand >> 17; g_rand ^= g_rand << 5; return g_rand % n; }

static bool ended(const char *s, size_t cap) { return memchr(s, 0, cap) != nullptr; }

static void readAll(const uint8_t *p, size_t n) {
  DhcpNote d; char w[17]; MdnsNote m; UpnpNote u;
  readDhcp(p, n, d); readWinName(p, n, w); readMdns(p, n, m); readUpnp(p, n, u);
  bool ok = ended(d.name, sizeof(d.name)) && ended(d.maker, sizeof(d.maker)) && ended(d.ask, sizeof(d.ask)) && ended(w, sizeof(w)) &&
            ended(m.type, sizeof(m.type)) && ended(m.name, sizeof(m.name)) && ended(m.model, sizeof(m.model)) &&
            ended(u.server, sizeof(u.server)) && ended(u.type, sizeof(u.type));
  if (!ok) { g_failed++; printf("FAILED  a text was not ended\n"); }
}

static void testBroken() {
  SECTION("broken packets");
  Edge edge;
  std::string s = "HTTP/1.1 200 OK\r\nSERVER: Linux/4.1 UPnP/1.0\r\nST: upnp:rootdevice\r\n\r\n";
  std::vector<Bytes> good = {dhcpPacket(PHONE, "Galaxy-S23", "android-dhcp-14"), winNamePacket(), tvPacket(), Bytes(s.begin(), s.end())};
  for (const Bytes &g : good) for (size_t n = 0; n <= g.size(); n++) readAll(edge.place(g.data(), n), n);   // cut anywhere
  Bytes loop(12, 0); loop[2] = 0x84; loop[7] = 1; loop.push_back(0xC0); loop.push_back(12);                // a name that points at itself
  readAll(edge.place(loop.data(), loop.size()), loop.size());
  for (int i = 0; i < 400000; i++) {
    Bytes b = good[rnd(4)];
    int hits = 1 + (int)rnd(6);
    for (int k = 0; k < hits; k++) b[rnd((uint32_t)b.size())] = (uint8_t)rnd(256);
    b.resize(1 + rnd((uint32_t)b.size()));
    readAll(edge.place(b.data(), b.size()), b.size());
  }
  for (int i = 0; i < 100000; i++) {
    Bytes b(1 + rnd(600));
    for (uint8_t &x : b) x = (uint8_t)rnd(256);
    b[0] = 1; if (b.size() > 8) { b[2] |= 0x80; b[4] = b[6] = b[8] = 0; }
    readAll(edge.place(b.data(), b.size()), b.size());
  }
  CHECK("half a million broken packets, no crash", true);
}

int main() {
  testAttacks();
  testTwins();
  testHosts();
  testNames();
  testCloud();
  testBroken();
  printf("\n%d checks, %d failed\n", g_checks, g_failed);
  return g_failed ? 1 : 0;
}
