#pragma once

// Protected-SSID whitelist. Networks whose SSID matches an entry are NEVER
// deauthed (they are excluded from the target selection). Mirrors the named-SSID
// protect list from the Shadow-Apple wl-refresh workflow.
//
// Entry syntax:
//   MyNetwork      exact match (case-insensitive)
//   Corp-*         trailing '*' = prefix match (e.g. matches Corp-2.4G / Corp-5G)
// Lines beginning with '#' and blank lines are ignored on load.

#include <furi.h>
#include <storage/storage.h>
#include <stdbool.h>

#define AUTOPCAP_WHITELIST_MAX 64
#define AUTOPCAP_WHITELIST_ENTRY_MAX 33 // 32-char SSID + NUL

typedef struct {
    char entries[AUTOPCAP_WHITELIST_MAX][AUTOPCAP_WHITELIST_ENTRY_MAX];
    int count;
} AutoPcapWhitelist;

AutoPcapWhitelist* auto_pcap_whitelist_alloc(void);
void auto_pcap_whitelist_free(AutoPcapWhitelist* wl);

int auto_pcap_whitelist_count(const AutoPcapWhitelist* wl);
const char* auto_pcap_whitelist_get(const AutoPcapWhitelist* wl, int index);

// Returns false if full or a duplicate.
bool auto_pcap_whitelist_add(AutoPcapWhitelist* wl, const char* ssid);
void auto_pcap_whitelist_remove(AutoPcapWhitelist* wl, int index);
void auto_pcap_whitelist_clear(AutoPcapWhitelist* wl);

// True if ssid is protected by any entry (exact ci or prefix wildcard).
bool auto_pcap_whitelist_match(const AutoPcapWhitelist* wl, const char* ssid);

// Index of an EXACT (case-insensitive) entry equal to ssid, or -1. Used by the
// scan-&-pick toggle (distinct from match(), which also honors '*' wildcards).
int auto_pcap_whitelist_index_of(const AutoPcapWhitelist* wl, const char* ssid);

// Persistence. path is a full filepath on /ext.
bool auto_pcap_whitelist_load(AutoPcapWhitelist* wl, Storage* storage, const char* path);
bool auto_pcap_whitelist_save(const AutoPcapWhitelist* wl, Storage* storage, const char* path);
