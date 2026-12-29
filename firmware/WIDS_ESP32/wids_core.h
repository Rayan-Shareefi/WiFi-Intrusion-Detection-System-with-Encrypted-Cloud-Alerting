/*
 * ============================================================================
 *  wids_core.h  —  the sensor's decisions
 * ----------------------------------------------------------------------------
 *  Nothing in this file needs the ESP32. It is plain C++, so the tests in
 *  tests/test_core.cpp run exactly this code on a PC.
 *
 *    AttackMeter   is somebody knocking devices off OUR WiFi?
 *    TwinWatch     is somebody copying our network name?
 *    HostTable     which devices are on the network right now?
 *    read...()     what do those devices say about themselves?
 *
 *  Everything that arrives over the air or the network is untrusted: every read
 *  below checks the length first and every text is copied into a fixed size.
 * ============================================================================
 */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

namespace wids {

// ---------------------------------------------------------------------------
//  Addresses
// ---------------------------------------------------------------------------
inline bool macEq(const uint8_t *a, const uint8_t *b) { return memcmp(a, b, 6) == 0; }

inline bool macEmpty(const uint8_t *m) {
  for (int i = 0; i < 6; i++) if (m[i]) return false;
  return true;
}

// Broadcast and multicast addresses: "everybody", never one device.
inline bool macIsGroup(const uint8_t *m) { return (m[0] & 0x01) != 0; }

inline void macText(const uint8_t *m, char out[18]) {
  snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
}

// Copy text that came from another device: printable ASCII only, always ended.
inline void copyText(char *out, size_t cap, const uint8_t *in, size_t n) {
  size_t used = 0;
  if (cap == 0) return;
  for (size_t i = 0; i < n && used + 1 < cap; i++) {
    uint8_t c = in[i];
    if (c == 0) break;
    if (c == ' ' && used == 0) continue;               // no leading blanks
    if (c >= 0x20 && c < 0x7F && c != '"' && c != '\\') out[used++] = (char)c;
  }
  while (used > 0 && out[used - 1] == ' ') used--;     // no trailing blanks
  out[used] = 0;
}

// ---------------------------------------------------------------------------
//  AttackMeter — deauthentication / disassociation floods
//
//  A few "you are disconnected" messages are normal: a phone leaving, a router
//  restarting. An attack is many of them, sent in the name of OUR router.
//  So a message only counts when
//    1. it names one of our own access points. Messages of other networks are
//       only counted as "nearby", even when they are addressed to everybody;
//    2. it is not a repeat. WiFi sends the same message again (same number)
//       when nobody confirms it, and one message is still one message.
//  And there must be enough of them: a big burst, or a steady stream.
// ---------------------------------------------------------------------------
struct Goodbye {              // one deauth or disassoc message
  uint8_t  to[6], from[6], network[6];
  uint16_t seq;               // the message's number
  bool     repeat;            // the sender marked it as "sending this again"
  int8_t   rssi;              // signal strength in dBm
};

struct Attack {
  uint32_t messages;          // different messages that raised the alarm
  uint32_t seconds;           // the time they were counted over
  int      rssi;              // their average signal strength
  uint8_t  network[6];        // which of our access points they named
  uint8_t  target[6];         // the one device they were aimed at...
  bool     everyone;          // ...or true when it was more than one
};

class AttackMeter {
 public:
  static const uint32_t WINDOW_MS     = 5000;   // messages are counted per 5 seconds
  static const uint32_t BURST         = 100;    // this many in one window, or
  static const uint32_t STEADY        = 30;     // this many in two of three windows
  static const uint32_t QUIET_WINDOWS = 120;    // 10 quiet minutes end an attack
  static const int      SLOTS         = 8;      // 40 s kept, so a slow upload loses nothing
  static const int      HOMES         = 8;

  void setHomes(const uint8_t (*list)[6], int n) {
    homeCount_ = 0;
    if (n > HOMES) n = HOMES;
    for (int i = 0; i < n; i++) memcpy(homes_[i], list[i], 6);
    homeCount_ = n;
  }

  bool isHome(const uint8_t *m) const {
    for (int i = 0; i < homeCount_; i++) if (macEq(homes_[i], m)) return true;
    return false;
  }

  // Called for every message, as it is heard.
  void note(const Goodbye &g, uint64_t nowMs) {
    if (!isHome(g.network)) { noteNearby(g.network); return; }
    if (isRepeat(g)) { repeats_++; return; }

    uint32_t no = (uint32_t)(nowMs / WINDOW_MS);
    Slot &s = slots_[no % SLOTS];
    if (!s.used || s.no != no) {
      s = Slot();
      s.used = true;
      s.no = no;
      memcpy(s.network, g.network, 6);
    }
    s.hits++;
    s.rssiSum += g.rssi;
    const uint8_t *client = macEq(g.from, g.network) ? g.to : g.from;
    if (macIsGroup(client)) s.everyone = true;
    else if (macEmpty(s.target)) memcpy(s.target, client, 6);
    else if (!macEq(s.target, client)) s.everyone = true;
  }

  // Called regularly. True once, when an attack starts.
  bool judge(uint64_t nowMs, Attack &out) {
    uint32_t current = (uint32_t)(nowMs / WINDOW_MS);
    if (!started_) { next_ = current; started_ = true; }
    if (current - next_ >= (uint32_t)SLOTS) next_ = current - SLOTS + 1;   // older ones are gone
    bool begins = false;
    for (; next_ != current; next_++) {                                    // finished windows only
      older_ = old_;
      old_ = last_;
      const Slot &s = slots_[next_ % SLOTS];
      last_ = (s.used && s.no == next_) ? s : Slot();

      bool steady = last_.hits >= STEADY && (old_.hits >= STEADY || older_.hits >= STEADY);
      if (last_.hits >= BURST || steady) {
        if (!attack_) { attack_ = true; begins = true; describe(out); }
        quiet_ = 0;
      } else if (attack_ && ++quiet_ >= QUIET_WINDOWS) {
        attack_ = false;
      }
    }
    return begins;
  }

  bool underAttack() const { return attack_; }

  // Messages in our router's name in this window and the one before.
  uint32_t recent(uint64_t nowMs) const {
    uint32_t current = (uint32_t)(nowMs / WINDOW_MS), n = 0;
    for (int i = 0; i < SLOTS; i++)
      if (slots_[i].used && current - slots_[i].no <= 1) n += slots_[i].hits;
    return n;
  }

  // Messages of other networks since the last call, and the busiest of them.
  uint32_t takeNearby(uint8_t mac[6]) {
    uint32_t n = nearby_;
    memcpy(mac, nearMac_, 6);
    nearby_ = 0;
    nearVotes_ = 0;
    memset(nearMac_, 0, 6);
    return n;
  }

 private:
  struct Slot {
    uint32_t no = 0, hits = 0;
    int32_t  rssiSum = 0;
    uint8_t  network[6] = {0}, target[6] = {0};
    bool     used = false, everyone = false;
  };
  struct Heard { uint8_t to[6], from[6]; uint16_t seq; bool used; };

  bool isRepeat(const Goodbye &g) {
    for (int i = 0; i < 4; i++) {
      const Heard &h = heard_[i];
      if (g.repeat && h.used && h.seq == g.seq && macEq(h.from, g.from) && macEq(h.to, g.to)) return true;
    }
    Heard &h = heard_[heardAt_];
    heardAt_ = (heardAt_ + 1) % 4;
    memcpy(h.to, g.to, 6);
    memcpy(h.from, g.from, 6);
    h.seq = g.seq;
    h.used = true;
    return false;
  }

  void noteNearby(const uint8_t *network) {            // majority vote: one address, no list
    nearby_++;
    if (nearVotes_ == 0) { memcpy(nearMac_, network, 6); nearVotes_ = 1; }
    else if (macEq(nearMac_, network)) nearVotes_++;
    else nearVotes_--;
  }

  void describe(Attack &out) const {
    const Slot *parts[3] = {&last_, &old_, &older_};
    int32_t rssi = 0;
    out = Attack();
    memcpy(out.network, last_.network, 6);
    memcpy(out.target, last_.target, 6);
    for (int i = 0; i < 3; i++) {
      const Slot &s = *parts[i];
      if (s.hits == 0) continue;
      out.messages += s.hits;
      out.seconds = (uint32_t)(i + 1) * (WINDOW_MS / 1000);
      rssi += s.rssiSum;
      if (s.everyone || (!macEmpty(s.target) && !macEq(s.target, out.target))) out.everyone = true;
    }
    out.rssi = out.messages ? (int)(rssi / (int32_t)out.messages) : 0;
    if (out.everyone) memset(out.target, 0xFF, 6);
  }

  uint8_t  homes_[HOMES][6] = {{0}};
  int      homeCount_ = 0;
  Slot     slots_[SLOTS];
  Slot     last_, old_, older_;
  Heard    heard_[4] = {};
  int      heardAt_ = 0;
  uint32_t next_ = 0, quiet_ = 0, repeats_ = 0;
  bool     started_ = false, attack_ = false;
  uint32_t nearby_ = 0, nearVotes_ = 0;
  uint8_t  nearMac_[6] = {0};
};

// ---------------------------------------------------------------------------
//  TwinWatch — another access point using our network name
//
//  Our own access points are "trusted": the ones seen while learning, and any
//  one the sensor really connected to (that needs our password). A stranger is
//  reported when it was seen in two scans, at most once a day.
// ---------------------------------------------------------------------------
class TwinWatch {
 public:
  static const int      SIZE       = 12;
  static const uint32_t AGAIN_S    = 86400;
  static const int      SCANS      = 2;

  // Returns true when the list changed (so it has to be saved again).
  bool trust(const uint8_t *mac) {
    if (macEmpty(mac) || isTrusted(mac)) return false;
    if (trustedCount_ < AttackMeter::HOMES) memcpy(trusted_[trustedCount_++], mac, 6);
    else {
      for (int i = 1; i < AttackMeter::HOMES; i++) memcpy(trusted_[i - 1], trusted_[i], 6);
      memcpy(trusted_[AttackMeter::HOMES - 1], mac, 6);
    }
    return true;
  }

  bool isTrusted(const uint8_t *mac) const {
    for (int i = 0; i < trustedCount_; i++) if (macEq(trusted_[i], mac)) return true;
    return false;
  }

  const uint8_t (*trusted() const)[6] { return trusted_; }
  int  trustedCount() const { return trustedCount_; }
  void clear() { trustedCount_ = 0; memset(strangers_, 0, sizeof(strangers_)); }

  // One access point with our name, as seen in scan number `scan`.
  bool see(const uint8_t *mac, uint32_t scan, uint32_t nowS) {
    if (isTrusted(mac)) return false;
    Stranger *s = nullptr, *oldest = &strangers_[0];
    for (int i = 0; i < SIZE; i++) {
      if (strangers_[i].used && macEq(strangers_[i].mac, mac)) { s = &strangers_[i]; break; }
      if (!strangers_[i].used || (oldest->used && strangers_[i].scan < oldest->scan)) oldest = &strangers_[i];
    }
    if (!s) {
      s = oldest;
      memset(s, 0, sizeof(*s));
      s->used = true;
      memcpy(s->mac, mac, 6);
    } else if (s->scan == scan) {
      return false;                                    // listed twice in the same scan
    }
    s->scan = scan;
    if (s->times < 255) s->times++;
    if (s->times < SCANS) return false;
    if (s->reported && nowS - s->reportedAt < AGAIN_S) return false;
    s->reported = true;
    s->reportedAt = nowS;
    return true;
  }

 private:
  struct Stranger { uint8_t mac[6]; uint8_t times; bool used, reported; uint32_t scan, reportedAt; };
  uint8_t  trusted_[AttackMeter::HOMES][6] = {{0}};
  int      trustedCount_ = 0;
  Stranger strangers_[SIZE] = {};
};

// ---------------------------------------------------------------------------
//  HostTable — the devices that answered on the network
// ---------------------------------------------------------------------------
struct Host {
  uint8_t  mac[6];
  bool     used;
  uint8_t  nameAsks;           // how often we asked for its Windows name
  uint32_t ip;                 // in network order, as lwIP keeps it
  uint32_t first, last;        // seconds since the sensor started
  uint32_t joined;             // when it last asked the router to let it in (0 = not heard)
  char dhcpName[33];           // the name it gave the router
  char dhcpMaker[33];          // the DHCP program it uses ("android-dhcp-14", "MSFT 5.0")
  char dhcpAsk[49];            // what it asked the router for: differs per system
  char winName[17];            // its Windows (NetBIOS) name
  char mdnsType[49];           // services it offers: "googlecast,airplay"
  char mdnsName[33];           // "Living Room TV"
  char mdnsModel[33];          // "BRAVIA 4K"
  char upnpServer[49];         // "Samsung UPnP SDK/1.0"
  char upnpType[13];           // "dial", "renderer", "gateway"
};

class HostTable {
 public:
  static const int      SIZE      = 40;
  static const uint32_t PRESENT_S = 900;       // not heard for 15 minutes = gone

  Host *byMac(const uint8_t *mac) {
    for (int i = 0; i < SIZE; i++) if (hosts_[i].used && macEq(hosts_[i].mac, mac)) return &hosts_[i];
    return nullptr;
  }
  Host *byIp(uint32_t ip) {                    // newest first: addresses get handed on
    Host *best = nullptr;
    for (int i = 0; i < SIZE; i++)
      if (hosts_[i].used && hosts_[i].ip == ip && ip != 0 && (!best || hosts_[i].last > best->last)) best = &hosts_[i];
    return best;
  }
  Host *at(int i) { return hosts_[i].used ? &hosts_[i] : nullptr; }

  static bool present(const Host &h, uint32_t nowS) { return h.used && nowS - h.last <= PRESENT_S; }

  int countPresent(uint32_t nowS) const {
    int n = 0;
    for (int i = 0; i < SIZE; i++) if (present(hosts_[i], nowS)) n++;
    return n;
  }

  // The device answered. `arrived` is set when it was not here a moment ago.
  Host *touch(const uint8_t *mac, uint32_t ip, uint32_t nowS, bool *arrived) {
    if (arrived) *arrived = false;
    if (macEmpty(mac) || macIsGroup(mac)) return nullptr;
    Host *h = byMac(mac);
    if (!h) {
      h = &hosts_[0];
      for (int i = 0; i < SIZE; i++) {
        if (!hosts_[i].used) { h = &hosts_[i]; break; }
        if (hosts_[i].last < h->last) h = &hosts_[i];      // full: the one not heard for longest
      }
      memset(h, 0, sizeof(*h));
      h->used = true;
      memcpy(h->mac, mac, 6);
      h->first = nowS;
      if (arrived) *arrived = true;
    } else if (!present(*h, nowS)) {
      h->nameAsks = 0;
      if (arrived) *arrived = true;
    }
    h->last = nowS;
    if (ip) h->ip = ip;
    return h;
  }

  void clear() { memset(hosts_, 0, sizeof(hosts_)); }

 private:
  Host hosts_[SIZE] = {};
};

// ---------------------------------------------------------------------------
//  What a device tells the router when it asks for an address (DHCP).
//  Phones hide their real address, but most still give a name here.
// ---------------------------------------------------------------------------
struct DhcpNote {
  uint8_t  mac[6];
  uint8_t  type;               // 1 = looking for a router, 3 = asking for an address
  uint32_t ip;                 // the address it wants (0 = did not say)
  char name[33], maker[33], ask[49];
};

inline bool readDhcp(const uint8_t *p, size_t n, DhcpNote &out) {
  static const uint8_t MAGIC[4] = {0x63, 0x82, 0x53, 0x63};
  memset(&out, 0, sizeof(out));
  if (n < 241 || p[0] != 1 || p[1] != 1 || p[2] != 6) return false;   // a request, Ethernet, 6-byte address
  if (memcmp(p + 236, MAGIC, 4) != 0) return false;
  memcpy(out.mac, p + 28, 6);
  memcpy(&out.ip, p + 12, 4);                                         // renewals carry it here
  char full[33] = "";
  for (size_t i = 240; i < n && p[i] != 255;) {
    if (p[i] == 0) { i++; continue; }                                 // padding
    if (i + 1 >= n) break;
    uint8_t code = p[i], len = p[i + 1];
    const uint8_t *v = p + i + 2;
    if (i + 2 + (size_t)len > n) break;                               // cut off: stop reading
    if (code == 53 && len >= 1) out.type = v[0];
    else if (code == 50 && len == 4) memcpy(&out.ip, v, 4);
    else if (code == 12) copyText(out.name, sizeof(out.name), v, len);
    else if (code == 60) copyText(out.maker, sizeof(out.maker), v, len);
    else if (code == 81 && len > 3 && !(v[0] & 0x04)) copyText(full, sizeof(full), v + 3, len - 3u);
    else if (code == 55) {
      size_t used = 0;
      for (uint8_t k = 0; k < len; k++) {
        char num[6];
        int w = snprintf(num, sizeof(num), k ? ",%u" : "%u", (unsigned)v[k]);
        if (used + (size_t)w + 1 > sizeof(out.ask)) break;
        memcpy(out.ask + used, num, (size_t)w + 1);
        used += (size_t)w;
      }
    }
    i += 2 + (size_t)len;
  }
  if (!out.name[0]) memcpy(out.name, full, sizeof(out.name));
  return (out.type == 1 || out.type == 3 || out.type == 8) && !macEmpty(out.mac) && !macIsGroup(out.mac);
}

// ---------------------------------------------------------------------------
//  Windows computers: ask "what is your name?" (NetBIOS, port 137)
// ---------------------------------------------------------------------------
inline size_t buildWinNameAsk(uint8_t *out, size_t cap, uint16_t id) {
  if (cap < 50) return 0;
  memset(out, 0, 50);
  out[0] = (uint8_t)(id >> 8); out[1] = (uint8_t)id;
  out[5] = 1;                                          // one question
  out[12] = 32;
  out[13] = 'C'; out[14] = 'K';                        // "*" = any name
  memset(out + 15, 'A', 30);
  out[47] = 0x21;                                      // list your names
  out[49] = 1;
  return 50;
}

inline bool readWinName(const uint8_t *p, size_t n, char out[17]) {
  out[0] = 0;
  if (n < 57 || !(p[2] & 0x80) || p[7] == 0) return false;            // must be an answer
  size_t at = 12;
  if (p[at] == 0x20) at += 34;                                        // the name it answers for
  else if ((p[at] & 0xC0) == 0xC0) at += 2;
  else return false;
  if (at + 11 > n || p[at] != 0x00 || p[at + 1] != 0x21) return false;
  at += 10;                                                           // type, class, lifetime, length
  uint8_t count = p[at++];
  for (uint8_t i = 0; i < count && at + 18 <= n; i++, at += 18) {
    bool group = (p[at + 16] & 0x80) != 0;
    if (p[at + 15] == 0x00 && !group) {                               // the computer's own name
      copyText(out, 17, p + at, 15);
      return out[0] != 0;
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
//  TVs, speakers, printers, Apple devices: "which services do you offer?" (mDNS)
// ---------------------------------------------------------------------------
inline size_t buildMdnsAsk(uint8_t *out, size_t cap) {
  static const char *const SERVICES[] = {
      "_googlecast", "_androidtvremote2", "_airplay", "_raop", "_apple-mobdev2", "_companion-link",
      "_ipp", "_printer", "_hap", "_spotify-connect", "_amzn-wplay", "_workstation", "_smb"};
  const size_t COUNT = sizeof(SERVICES) / sizeof(SERVICES[0]);
  if (cap < 12) return 0;
  memset(out, 0, 12);
  out[5] = (uint8_t)COUNT;
  size_t at = 12;
  for (size_t s = 0; s < COUNT; s++) {
    size_t len = strlen(SERVICES[s]);
    if (at + 1 + len + 5 + 7 + 4 > cap) return 0;
    out[at++] = (uint8_t)len;
    memcpy(out + at, SERVICES[s], len); at += len;
    memcpy(out + at, "\x04_tcp\x05local\x00", 12); at += 12;
    out[at++] = 0; out[at++] = 12;                     // "who offers this?"
    out[at++] = 0x80; out[at++] = 1;                   // answer to me, not to everybody
  }
  return at;
}

// Reads one DNS name. Returns where the data goes on, or 0 when it is broken.
// `label` gets the first part, `rest` the second ("Living Room", "_googlecast").
inline size_t readDnsName(const uint8_t *p, size_t n, size_t at,
                          char *label, size_t labelCap, char *rest, size_t restCap) {
  size_t after = 0;
  int part = 0, jumps = 0;
  if (labelCap) label[0] = 0;
  if (restCap) rest[0] = 0;
  while (at < n) {
    uint8_t len = p[at];
    if ((len & 0xC0) == 0xC0) {                        // "the rest is over there"
      if (at + 1 >= n || ++jumps > 8) return 0;
      if (!after) after = at + 2;
      at = ((size_t)(len & 0x3F) << 8) | p[at + 1];
      continue;
    }
    if (len & 0xC0) return 0;
    if (len == 0) return after ? after : at + 1;
    if (at + 1 + (size_t)len > n || ++part > 20) return 0;
    if (part == 1) copyText(label, labelCap, p + at + 1, len);
    if (part == 2) copyText(rest, restCap, p + at + 1, len);
    at += 1 + (size_t)len;
  }
  return 0;
}

inline void addWord(char *list, size_t cap, const char *word) {
  size_t have = strlen(list), add = strlen(word);
  if (!add) return;
  for (const char *q = list; (q = strstr(q, word)) != nullptr; q += 1)     // already listed?
    if ((q == list || q[-1] == ',') && (q[add] == 0 || q[add] == ',')) return;
  if (have + (have ? 1 : 0) + add + 1 > cap) return;
  if (have) list[have++] = ',';
  memcpy(list + have, word, add + 1);
}

struct MdnsNote { char type[49], name[33], model[33]; };

inline bool readMdns(const uint8_t *p, size_t n, MdnsNote &out) {
  memset(&out, 0, sizeof(out));
  if (n < 12 || !(p[2] & 0x80)) return false;                         // must be an answer
  size_t questions = ((size_t)p[4] << 8) | p[5];
  size_t records = (((size_t)p[6] << 8) | p[7]) + (((size_t)p[8] << 8) | p[9]) + (((size_t)p[10] << 8) | p[11]);
  size_t at = 12;
  char label[33], rest[33];
  bool friendly = false;
  for (size_t q = 0; q < questions; q++) {
    at = readDnsName(p, n, at, label, sizeof(label), rest, sizeof(rest));
    if (!at || at + 4 > n) return false;
    at += 4;
  }
  if (records > 64) records = 64;
  for (size_t r = 0; r < records; r++) {
    at = readDnsName(p, n, at, label, sizeof(label), rest, sizeof(rest));
    if (!at || at + 10 > n) break;
    uint16_t type = (uint16_t)((p[at] << 8) | p[at + 1]);
    size_t len = ((size_t)p[at + 8] << 8) | p[at + 9];
    at += 10;
    if (at + len > n) break;
    if (type == 12 && label[0] == '_') {                              // "this device offers <service>"
      char who[33], service[33];
      if (readDnsName(p, n, at, who, sizeof(who), service, sizeof(service))) {
        addWord(out.type, sizeof(out.type), (who[0] == '_' ? who : label) + 1);
        if (who[0] && who[0] != '_' && !out.name[0]) memcpy(out.name, who, sizeof(out.name));
      }
    } else if (type == 16) {                                          // details: "fn=Living Room TV"
      for (size_t t = at; t < at + len;) {
        size_t w = p[t++];
        if (w == 0 || t + w > at + len) break;
        const uint8_t *s = p + t;
        if (w > 3 && !memcmp(s, "fn=", 3)) { copyText(out.name, sizeof(out.name), s + 3, w - 3); friendly = true; }
        else if (w > 3 && (!memcmp(s, "md=", 3) || !memcmp(s, "am=", 3) || !memcmp(s, "ty=", 3)))
          copyText(out.model, sizeof(out.model), s + 3, w - 3);
        else if (w > 6 && !memcmp(s, "model=", 6)) copyText(out.model, sizeof(out.model), s + 6, w - 6);
        else if (w > 5 && !memcmp(s, "rpMd=", 5)) copyText(out.model, sizeof(out.model), s + 5, w - 5);
        t += w;
      }
    }
    at += len;
  }
  // Some names start with an address. "A1B2C3D4E5F6@Living Room": keep the readable half.
  // "70:EE:50:11:22:33@fe80::1": nothing readable in it.
  char *sign = friendly ? nullptr : strchr(out.name, '@');
  if (sign && sign - out.name == 12) memmove(out.name, sign + 1, strlen(sign + 1) + 1);
  else if (sign && sign - out.name == 17) out.name[0] = 0;
  return out.type[0] || out.name[0] || out.model[0];
}

// ---------------------------------------------------------------------------
//  TVs and consoles again, the other common way (UPnP / SSDP)
// ---------------------------------------------------------------------------
inline size_t buildUpnpAsk(char *out, size_t cap, int turn) {
  static const char *const WHAT[] = {"upnp:rootdevice", "urn:dial-multiscreen-org:service:dial:1",
                                     "urn:schemas-upnp-org:device:MediaRenderer:1"};
  int w = snprintf(out, cap,
                   "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
                   "MX: 2\r\nST: %s\r\n\r\n", WHAT[turn % 3]);
  return (w > 0 && (size_t)w < cap) ? (size_t)w : 0;
}

struct UpnpNote { char server[49], type[13]; };

inline bool readUpnp(const uint8_t *p, size_t n, UpnpNote &out) {
  memset(&out, 0, sizeof(out));
  if (n < 12 || memcmp(p, "HTTP/1.", 7) != 0) return false;
  size_t start = 0;
  for (size_t i = 0; i <= n; i++) {
    if (i < n && p[i] != '\n') continue;
    size_t len = i - start;
    const uint8_t *line = p + start;
    if (len > 7 && (line[0] | 32) == 's' && (line[1] | 32) == 'e' && (line[2] | 32) == 'r' &&
        (line[3] | 32) == 'v' && (line[4] | 32) == 'e' && (line[5] | 32) == 'r' && line[6] == ':')
      copyText(out.server, sizeof(out.server), line + 7, len - 7);
    if (len > 3 && (line[0] | 32) == 's' && (line[1] | 32) == 't' && line[2] == ':') {
      char what[64];
      copyText(what, sizeof(what), line + 3, len - 3);
      if (strstr(what, "dial-multiscreen")) memcpy(out.type, "dial", 5);
      else if (strstr(what, "MediaRenderer")) memcpy(out.type, "renderer", 9);
      else if (strstr(what, "InternetGateway")) memcpy(out.type, "gateway", 8);
    }
    start = i + 1;
  }
  return out.server[0] || out.type[0];
}

// ---------------------------------------------------------------------------
//  Trying again: quickly at first, then every five minutes
// ---------------------------------------------------------------------------
inline uint32_t retryDelayMs(uint32_t failures) {
  static const uint32_t SECONDS[] = {0, 5, 15, 60, 120, 300};
  const uint32_t LAST = sizeof(SECONDS) / sizeof(SECONDS[0]) - 1;
  return SECONDS[failures > LAST ? LAST : failures] * 1000u;
}

// The cloud does not answer although the WiFi looks fine: what now? Asked after every failure.
//   silentMs    since the cloud last answered
//   failures    in a row, also over a new WiFi connection
//   vainStarts  restarts for this reason that did not bring an answer
// The first restart comes early, because it repairs whatever got stuck in the sensor. Did it not
// help, then the internet is down, and the next one can wait.
enum Repair : uint8_t { REPAIR_NONE, REPAIR_REJOIN, REPAIR_RADIO, REPAIR_RESTART };
inline Repair cloudRepair(uint32_t silentMs, uint32_t failures, uint32_t vainStarts) {
  if (failures == 0) return REPAIR_NONE;
  if (failures >= 9 && silentMs >= (vainStarts == 0 ? 15u : 45u) * 60000u) return REPAIR_RESTART;
  if (failures % 8 == 0) return REPAIR_RADIO;
  if (failures % 4 == 0) return REPAIR_REJOIN;
  return REPAIR_NONE;
}

}  // namespace wids
