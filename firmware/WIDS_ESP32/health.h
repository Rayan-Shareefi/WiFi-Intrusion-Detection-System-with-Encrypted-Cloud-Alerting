/*
 * ============================================================================
 *  health.h  —  staying alive, and remembering why it stopped
 * ----------------------------------------------------------------------------
 *  1. A watchdog restarts the board when the program hangs for two minutes.
 *  2. The "black box" is a small piece of memory that survives a restart (not a
 *     power cut). It keeps what the program was doing, and the alerts that
 *     could not be sent yet.
 *  3. After a crash the chip writes a crash record to flash. Its short version
 *     goes along with the next report, so a crash can be explained later without
 *     the board being on a computer.
 * ============================================================================
 */
#pragma once
#include <Arduino.h>
#include <ArduinoJson.h>
#include <esp_core_dump.h>
#include <esp_heap_caps.h>
#include <esp_rom_crc.h>
#include <esp_rtc_time.h>
#include <esp_system.h>
#include <esp_task_wdt.h>
#include <esp_timer.h>
#include "wids_core.h"

#define WATCHDOG_MS      120000UL   // longer than the slowest upload (about 75 s)
#define QUICK_CRASH_S    600        // a crash this soon after starting counts as "quick"
#define LOW_MEMORY       45000      // bytes; one encrypted upload needs about 40,000
#define TLS_BLOCK        17000      // the encryption asks for two pieces of this size at once

inline uint64_t nowMs() { return (uint64_t)esp_timer_get_time() / 1000; }          // never wraps around
inline uint32_t upSeconds() { return (uint32_t)(esp_timer_get_time() / 1000000); }
inline uint32_t slowSeconds() { return (uint32_t)(esp_rtc_get_time_us() / 1000000); }   // goes on over a restart

// ---- What the program is doing (told in the next report if it stops there) ---
enum Step : uint8_t { STEP_START, STEP_WIFI, STEP_LISTEN, STEP_DEVICES, STEP_NAMES, STEP_SCAN, STEP_SEND, STEP_COUNT };
static const char *const STEP_NAME[STEP_COUNT] = {"start", "wifi", "listen", "devices", "names", "scan", "send"};

// ---- One alert waiting to be sent -------------------------------------------
enum NoteKind : uint8_t { NOTE_NONE, NOTE_ATTACK, NOTE_TWIN, NOTE_TEST };
struct Note {
  uint8_t  kind, channel;
  int8_t   rssi, routerRssi;
  uint8_t  mac[6], target[6];
  uint32_t count, seconds, at;       // at = slowSeconds() when it happened
  char     lock[12];                 // how a copied network is protected
};

struct BlackBox {
  uint32_t magic, check;
  uint32_t restarts;                 // since the power came on
  uint32_t ranFor;                   // seconds, written every minute
  uint32_t quick;                    // quick crashes in a row
  uint32_t lost;                     // alerts thrown away because the list was full
  uint32_t vain;                     // restarts because of the cloud, without an answer since
  char     plan[12];                 // why the program restarted itself
  char     trouble[24];              // why the last failed upload failed
  Note     notes[6];
  volatile uint8_t step;             // written all the time, so not part of the check
};
static const uint32_t BOX_MAGIC = 0x57494433;      // "WID3"
static const int      BOX_NOTES = 6;
RTC_NOINIT_ATTR static BlackBox g_box;

struct BootStory {
  const char *reason = "power";      // power, weak_power, crash, frozen, button, other, or our own plan
  const char *step = "";
  char        plan[12] = "";
  uint32_t    ranFor = 0;
  uint8_t     safe = 0;              // 1 = no device names, 2 = no device search either
  bool        crashRecord = false;
};
static BootStory g_boot;

inline uint32_t boxCheck() {
  const uint8_t *from = (const uint8_t *)&g_box.restarts;
  return esp_rom_crc32_le(0, from, (uint32_t)((const uint8_t *)&g_box.step - from));
}
inline void boxSave() { g_box.check = boxCheck(); }
inline void step(Step s) { g_box.step = s; }

inline void feedWatchdog() { esp_task_wdt_reset(); }

inline void healthBegin() {
  esp_reset_reason_t r = esp_reset_reason();
  bool kept = r != ESP_RST_POWERON && g_box.magic == BOX_MAGIC && g_box.check == boxCheck();
  if (!kept) {
    memset((void *)&g_box, 0, sizeof(g_box));
    g_box.magic = BOX_MAGIC;
  } else {
    g_box.restarts++;
    g_boot.ranFor = g_box.ranFor;
    if (g_box.step < STEP_COUNT) g_boot.step = STEP_NAME[g_box.step];
  }

  bool bad = true;
  switch (r) {
    case ESP_RST_PANIC: case ESP_RST_CPU_LOCKUP:                    g_boot.reason = "crash";      break;
    case ESP_RST_INT_WDT: case ESP_RST_TASK_WDT: case ESP_RST_WDT:  g_boot.reason = "frozen";     break;
    case ESP_RST_BROWNOUT: case ESP_RST_PWR_GLITCH:                 g_boot.reason = "weak_power"; break;
    default:
      bad = false;
      if (r == ESP_RST_POWERON) g_boot.reason = "power";
      else if (r == ESP_RST_EXT) g_boot.reason = "button";
      else if (r == ESP_RST_SW && g_box.plan[0]) { strlcpy(g_boot.plan, g_box.plan, sizeof(g_boot.plan)); g_boot.reason = g_boot.plan; }
      else g_boot.reason = "other";
  }
  g_box.quick = (bad && kept && g_box.ranFor < QUICK_CRASH_S) ? g_box.quick + 1 : 0;
  g_boot.safe = g_box.quick >= 5 ? 2 : g_box.quick >= 3 ? 1 : 0;    // keep crashing? leave the extras out
  g_box.plan[0] = 0;
  g_box.ranFor = 0;
  boxSave();
  step(STEP_START);

  g_boot.crashRecord = esp_core_dump_image_check() == ESP_OK;

  esp_task_wdt_config_t dog = {};
  dog.timeout_ms = WATCHDOG_MS;
  dog.idle_core_mask = 1 << 0;       // as before: core 0, where the WiFi runs
  dog.trigger_panic = true;          // restart, and leave a crash record
  if (esp_task_wdt_reconfigure(&dog) != ESP_OK) esp_task_wdt_init(&dog);
  esp_task_wdt_add(NULL);            // new: also watch this program
}

// Restart on purpose, and remember why. Unsent alerts stay in the black box.
[[noreturn]] inline void restartBecause(const char *why) {
  Serial.printf("[HEALTH] restarting on purpose: %s\n", why);
  Serial.flush();
  strlcpy(g_box.plan, why, sizeof(g_box.plan));
  g_box.ranFor = upSeconds();
  boxSave();
  esp_restart();
  while (true) {}
}

// Why did an upload fail? Goes along with the next report that arrives.
inline void setTrouble(const char *what) {
  strlcpy(g_box.trouble, what, sizeof(g_box.trouble));
  boxSave();
}
inline void setTrouble(const char *what, int code) {
  snprintf(g_box.trouble, sizeof(g_box.trouble), "%s %d", what, code);
  boxSave();
}

// Is there memory for an encrypted upload? One big free piece is not enough: it needs two.
// Asking for them is the only reliable way to know. Only call this while no upload is running.
inline bool roomToSend() {
  if (esp_get_free_heap_size() < LOW_MEMORY) return false;
  void *in = heap_caps_malloc(TLS_BLOCK, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
  void *out = in ? heap_caps_malloc(TLS_BLOCK, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT) : nullptr;
  bool ok = out != nullptr;
  heap_caps_free(out);
  heap_caps_free(in);
  return ok;
}

// Once a minute: write down how long we have been running, and check the memory.
inline void healthTick() {
  static uint32_t next = 60, low = 0;
  uint32_t up = upSeconds();
  if (up < next) return;
  next = up + 60;
  g_box.ranFor = up;
  if (up >= QUICK_CRASH_S) g_box.quick = 0;
  boxSave();
  low = roomToSend() ? 0 : low + 1;
  if (low >= 5) { setTrouble("memory"); restartBecause("memory"); }
}

// The short version of the crash record: where it crashed and the calls before.
inline void describeCrash(JsonDocument &doc) {
  if (!g_boot.crashRecord) return;
  esp_core_dump_summary_t *s = (esp_core_dump_summary_t *)calloc(1, sizeof(esp_core_dump_summary_t));
  if (!s) return;
  if (esp_core_dump_get_summary(s) == ESP_OK) {
    char hex[12];
    String calls;
    uint32_t depth = s->exc_bt_info.depth > 16 ? 16 : s->exc_bt_info.depth;
    for (uint32_t i = 0; i < depth; i++) { snprintf(hex, sizeof(hex), i ? " %08x" : "%08x", (unsigned)s->exc_bt_info.bt[i]); calls += hex; }
    char task[17] = "", build[sizeof(s->app_elf_sha256) + 1] = "";
    wids::copyText(task, sizeof(task), (const uint8_t *)s->exc_task, sizeof(s->exc_task));
    wids::copyText(build, sizeof(build), s->app_elf_sha256, sizeof(s->app_elf_sha256));
    snprintf(hex, sizeof(hex), "%08x", (unsigned)s->exc_pc);
    JsonObject c = doc["crash"].to<JsonObject>();
    c["task"]  = String(task);
    c["cause"] = s->ex_info.exc_cause;
    c["at"]    = String(hex);
    c["calls"] = calls;
    c["build"] = String(build);
  }
  free(s);
}

// Once the cloud has it, the record is not needed any more.
inline void crashDelivered() {
  if (!g_boot.crashRecord) return;
  esp_core_dump_image_erase();
  g_boot.crashRecord = false;
}

// ---- Alerts waiting to be sent -----------------------------------------------
inline Note *oldestNote() {
  Note *best = nullptr;
  uint32_t now = slowSeconds(), age = 0;
  for (int i = 0; i < BOX_NOTES; i++) {
    Note &n = g_box.notes[i];
    if (n.kind != NOTE_NONE && (!best || now - n.at > age)) { best = &n; age = now - n.at; }
  }
  return best;
}

inline Note *newNote(NoteKind kind) {
  Note *n = nullptr;
  for (int i = 0; i < BOX_NOTES && !n; i++) if (g_box.notes[i].kind == NOTE_NONE) n = &g_box.notes[i];
  if (!n) { n = oldestNote(); g_box.lost++; }
  memset(n, 0, sizeof(*n));
  n->kind = kind;
  n->at = slowSeconds();
  return n;
}
