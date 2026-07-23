#pragma once

// Parser for ESP32 Marauder "list -a" output.
//
// Marauder prints one line per access point (see CommandLine.cpp):
//   [<index>][CH:<channel>] <essid> <rssi>
//   [<index>][CH:<channel>] <essid> <rssi> (selected)
// The essid may contain spaces and may be empty (hidden AP). BSSID is not
// printed, so whitelist matching is by SSID name (same as wl-refresh).

#include <stdbool.h>

#define AUTOPCAP_AP_SSID_MAX 33
#define AUTOPCAP_AP_MAX 128

typedef struct {
    int index;
    int channel;
    int rssi;
    bool selected;
    char ssid[AUTOPCAP_AP_SSID_MAX];
} AutoPcapApRecord;

// Parse all AP lines found in text into out[0..max). Returns count parsed.
int auto_pcap_parse_ap_list(const char* text, AutoPcapApRecord* out, int max);

// Parse a single line into rec. Returns true if it was a valid AP line.
bool auto_pcap_parse_ap_line(const char* line, AutoPcapApRecord* rec);
