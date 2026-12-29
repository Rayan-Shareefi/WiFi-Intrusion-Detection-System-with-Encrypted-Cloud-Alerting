/*
 * ============================================================================
 *  lan_scan.h  —  which devices are on your network right now, and their names
 * ----------------------------------------------------------------------------
 *  The sensor is a normal member of your WiFi, so it can simply ask.
 *
 *  Who is here?   Every 5 minutes it asks each address in your network "who has
 *                 this address?" (ARP). Every connected device has to answer that,
 *                 also on 5 GHz and on a cable. Devices it already knows are asked
 *                 again every minute, because sleeping phones miss a question.
 *  Who is it?     Devices say their name when they ask the router for an address
 *                 (DHCP). Computers, TVs, printers and speakers also answer when
 *                 asked (NetBIOS, mDNS, UPnP).
 *
 *  Nothing here waits: tick() does one small piece of work and returns.
 * ============================================================================
 */
#pragma once
#include <WiFi.h>
#include <esp_netif.h>
#include <esp_netif_net_stack.h>
#include <lwip/etharp.h>
#include <lwip/sockets.h>
#include <lwip/tcpip.h>
#include "health.h"
#include "wids_core.h"

#define SWEEP_EVERY_MS   300000UL   // look through the whole network every 5 minutes
#define CHECK_EVERY_MS   60000UL    // ask the devices we know every minute
#define NAMES_EVERY_MS   600000UL   // ask TVs and speakers for their name every 10 minutes

class LanScan {
 public:
  wids::HostTable hosts;
  bool     arrived = false;         // somebody appeared or joined again: tell the cloud soon
  uint32_t sweeps = 0;              // complete looks since the start

  // After joining the WiFi.
  void open(uint64_t now, bool names) {
    close();
    esp_netif_t *e = WiFi.STA.netif();
    net_ = e ? (struct netif *)esp_netif_get_netif_impl(e) : nullptr;
    if (!net_) return;
    ownIp_ = (uint32_t)WiFi.localIP();
    gateway_ = (uint32_t)WiFi.gatewayIP();
    WiFi.macAddress(ownMac_);
    uint32_t mask = ntohl((uint32_t)WiFi.subnetMask());
    if (mask < 0xFFFFFF00UL) mask = 0xFFFFFF00UL;                  // a very big network: our part of it
    base_ = ntohl(ownIp_) & mask;
    uint32_t size = ~mask;
    count_ = size > 1 ? (int)(size - 1) : 0;                       // 254 in a normal home
    if (names) {
      ears_ = openUdp(67);                                         // devices asking the router for an address
      mouth_ = openUdp(0);                                         // our own questions and their answers
    }
    nextSweep_ = now + 1000;
    nextCheck_ = now + CHECK_EVERY_MS;
    nextRound_ = now + 6000;
  }

  void close() {
    if (ears_ >= 0) lwip_close(ears_);
    if (mouth_ >= 0) lwip_close(mouth_);
    ears_ = mouth_ = -1;
    net_ = nullptr;
    batchLen_ = 0;
    pass_ = 0;
  }

  // Somebody seems to have joined: look again shortly.
  void lookSoon(uint64_t now) {
    uint64_t at = lastSweep_ + 45000 > now + 4000 ? lastSweep_ + 45000 : now + 4000;
    if (at < nextSweep_) nextSweep_ = at;
  }

  void tick(uint64_t now) {
    if (!net_ || !netif_is_up(net_)) return;
    step(STEP_DEVICES);
    if (batchLen_ > 0) {                                           // waiting for answers
      if (now >= nextLook_) { collect(); nextLook_ = now + 80; }
      if (now >= batchEnd_) { collect(); batchLen_ = 0; }
    }
    if (batchLen_ == 0) {
      if (pass_ > 0) sweepOn(now);
      else if (now >= nextSweep_) { memset(answered_, 0, sizeof(answered_)); pass_ = 1; at_ = 0; sweepOn(now); }
      else if (now >= nextCheck_) checkKnown(now);
    }
    if (mouth_ >= 0) { step(STEP_NAMES); readNames(now); askNames(now); }
  }

  uint32_t gateway() const { return gateway_; }
  bool     isGateway(const wids::Host &h) const { return h.ip == gateway_; }

 private:
  static const int BATCH = 8;       // the chip remembers 10 answers at a time

  // ---- who is here -----------------------------------------------------------
  void ask(uint64_t now, uint32_t waitMs) {
    LOCK_TCPIP_CORE();
    etharp_cleanup_netif(net_);                                    // forget old answers: only fresh ones count
    for (int i = 0; i < batchLen_; i++) {
      ip4_addr_t a;
      a.addr = batch_[i];
      etharp_request(net_, &a);
    }
    UNLOCK_TCPIP_CORE();
    nextLook_ = now + 80;
    batchEnd_ = now + waitMs;
  }

  void collect() {
    struct { uint32_t ip; uint8_t mac[6]; } got[ARP_TABLE_SIZE];
    int n = 0;
    LOCK_TCPIP_CORE();
    for (size_t i = 0; i < ARP_TABLE_SIZE; i++) {
      ip4_addr_t *ip = nullptr;
      struct netif *where = nullptr;
      struct eth_addr *mac = nullptr;
      if (etharp_get_entry(i, &ip, &where, &mac) && where == net_ && ip && mac) {
        got[n].ip = ip->addr;
        memcpy(got[n].mac, mac->addr, 6);
        n++;
      }
    }
    UNLOCK_TCPIP_CORE();
    for (int i = 0; i < n; i++) if (got[i].ip == gateway_) memcpy(gatewayMac_, got[i].mac, 6);
    for (int i = 0; i < n; i++) {
      if (got[i].ip == ownIp_ || wids::macEq(got[i].mac, ownMac_)) continue;
      uint32_t place = ntohl(got[i].ip) - base_ - 1;
      if (place >= (uint32_t)count_) continue;                     // not from our network
      answered_[place >> 3] |= (uint8_t)(1 << (place & 7));
      if (got[i].ip != gateway_ && wids::macEq(got[i].mac, gatewayMac_)) continue;   // a router answering for others
      note(got[i].mac, got[i].ip);
    }
  }

  wids::Host *note(const uint8_t *mac, uint32_t ip) {
    bool fresh = false;
    wids::Host *h = hosts.touch(mac, ip, upSeconds(), &fresh);
    if (h && fresh) {
      arrived = true;
      uint64_t soon = nowMs() + 2000;
      if (soon < nextRound_) nextRound_ = soon;                    // ask what it is
    }
    return h;
  }

  void sweepOn(uint64_t now) {
    batchLen_ = 0;
    while (batchLen_ < BATCH && at_ < count_) {
      int place = at_++;
      uint32_t ip = htonl(base_ + 1 + (uint32_t)place);
      if (ip == ownIp_ || (answered_[place >> 3] & (1 << (place & 7)))) continue;
      batch_[batchLen_++] = ip;
    }
    if (batchLen_ > 0) { ask(now, pass_ == 1 ? 300 : 450); return; }
    if (pass_ == 1) { pass_ = 2; at_ = 0; return; }                // a second look for those who slept
    pass_ = 0;
    at_ = 0;
    sweeps++;
    lastSweep_ = now;
    nextSweep_ = now + SWEEP_EVERY_MS;
    nextCheck_ = now + CHECK_EVERY_MS;
  }

  void checkKnown(uint64_t now) {
    uint32_t up = upSeconds();
    batchLen_ = 0;
    while (batchLen_ < BATCH && at_ < wids::HostTable::SIZE) {
      wids::Host *h = hosts.at(at_++);
      if (h && h->ip && wids::HostTable::present(*h, up) && up - h->last > 40) batch_[batchLen_++] = h->ip;
    }
    if (batchLen_ > 0) { ask(now, 900); return; }
    at_ = 0;
    nextCheck_ = now + CHECK_EVERY_MS;
  }

  // ---- who is it ---------------------------------------------------------------
  static int openUdp(uint16_t port) {
    int s = lwip_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s < 0) return -1;
    int yes = 1;
    lwip_setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    lwip_setsockopt(s, SOL_SOCKET, SO_BROADCAST, &yes, sizeof(yes));
    struct sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (lwip_bind(s, (struct sockaddr *)&a, sizeof(a)) < 0) { lwip_close(s); return -1; }
    return s;
  }

  void say(uint32_t ip, uint16_t port, const void *data, size_t n) {
    struct sockaddr_in to = {};
    to.sin_family = AF_INET;
    to.sin_port = htons(port);
    to.sin_addr.s_addr = ip;
    if (n > 0) lwip_sendto(mouth_, data, n, MSG_DONTWAIT, (struct sockaddr *)&to, sizeof(to));
  }

  template <size_t N> static void keep(char (&to)[N], const char *from) { if (from[0]) strlcpy(to, from, N); }

  void readNames(uint64_t now) {
    struct sockaddr_in from;
    for (int i = 0; i < 3 && ears_ >= 0; i++) {
      int n = lwip_recvfrom(ears_, buf_, sizeof(buf_), MSG_DONTWAIT, nullptr, nullptr);
      if (n <= 0) break;
      wids::DhcpNote d;
      if (!wids::readDhcp(buf_, (size_t)n, d) || wids::macEq(d.mac, ownMac_)) continue;
      uint32_t place = ntohl(d.ip) - base_ - 1;
      wids::Host *h = note(d.mac, place < (uint32_t)count_ ? d.ip : 0);
      if (!h) continue;
      keep(h->dhcpName, d.name);
      keep(h->dhcpMaker, d.maker);
      keep(h->dhcpAsk, d.ask);
      h->joined = upSeconds();                                     // it just joined (again)
      arrived = true;
      lookSoon(now);
    }
    for (int i = 0; i < 6; i++) {
      socklen_t len = sizeof(from);
      int n = lwip_recvfrom(mouth_, buf_, sizeof(buf_), MSG_DONTWAIT, (struct sockaddr *)&from, &len);
      if (n <= 0) break;
      wids::Host *h = hosts.byIp(from.sin_addr.s_addr);
      if (!h) continue;
      wids::UpnpNote u;
      wids::MdnsNote m;
      char win[17];
      if (ntohs(from.sin_port) == 137) {
        if (wids::readWinName(buf_, (size_t)n, win)) keep(h->winName, win);
      } else if (wids::readUpnp(buf_, (size_t)n, u)) {
        keep(h->upnpServer, u.server);
        if (u.type[0] && strcmp(h->upnpType, "dial") != 0) keep(h->upnpType, u.type);
      } else if (wids::readMdns(buf_, (size_t)n, m)) {
        for (char *w = strtok_r(m.type, ",", &word_); w; w = strtok_r(nullptr, ",", &word_)) wids::addWord(h->mdnsType, sizeof(h->mdnsType), w);
        keep(h->mdnsName, m.name);
        keep(h->mdnsModel, m.model);
      }
    }
  }

  void askNames(uint64_t now) {
    if (now < nextAsk_) return;
    nextAsk_ = now + 250;
    if (now >= nextRound_) {                                       // everybody at once: TVs, speakers, printers
      say(inet_addr("224.0.0.251"), 5353, buf_, wids::buildMdnsAsk(buf_, sizeof(buf_)));
      say(inet_addr("239.255.255.250"), 1900, buf_, wids::buildUpnpAsk((char *)buf_, sizeof(buf_), turn_));
      nextRound_ = now + (++turn_ % 3 ? 3000 : NAMES_EVERY_MS);    // three different questions, then a pause
      return;
    }
    uint32_t up = upSeconds();
    for (int i = 0; i < wids::HostTable::SIZE; i++) {              // computers: one by one
      who_ = (who_ + 1) % wids::HostTable::SIZE;
      wids::Host *h = hosts.at(who_);
      if (!h || !h->ip || h->winName[0] || h->nameAsks >= 3 || !wids::HostTable::present(*h, up)) continue;
      h->nameAsks++;
      say(h->ip, 137, buf_, wids::buildWinNameAsk(buf_, sizeof(buf_), (uint16_t)(0x5700 + who_)));
      nextAsk_ = now + 700;
      return;
    }
  }

  struct netif *net_ = nullptr;
  uint32_t ownIp_ = 0, gateway_ = 0, base_ = 0;
  uint8_t  ownMac_[6] = {0}, gatewayMac_[6] = {0};
  int      count_ = 0, at_ = 0, pass_ = 0;
  uint8_t  answered_[32] = {0};
  uint32_t batch_[BATCH] = {0};
  int      batchLen_ = 0;
  uint64_t batchEnd_ = 0, nextLook_ = 0, nextSweep_ = 0, nextCheck_ = 0, lastSweep_ = 0;
  uint64_t nextAsk_ = 0, nextRound_ = 0;
  int      ears_ = -1, mouth_ = -1, who_ = 0;
  uint32_t turn_ = 0;
  char    *word_ = nullptr;
  uint8_t  buf_[1024];
};
