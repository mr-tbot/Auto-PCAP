#pragma once

// Automation engine: the on-Flipper reimplementation of the Shadow-Apple
// switch-mode/hcxdumptool workflow, driving Marauder over UART.
//
// Per round:
//   1. stopscan; clearlist -a
//   2. scanap  (scan_secs)
//   3. list -a  -> parse APs
//   4. targets = APs whose SSID is NOT on the whitelist (+ rssi/hidden filters)
//   5. select -a <target indices>          (chunked; select toggles per index)
//   6. for each distinct target channel:
//        sniffpmkid -c <ch> -d -l -serial   (deauth ONLY selected + capture EAPOL/PMKID)
//        -> stopscan
//   7. loop
//
// -d -l => Marauder WIFI_SCAN_ACTIVE_LIST_EAPOL = "TARGETED PMKID sniff with
// deauthentication": deauth is restricted to the selected (non-whitelisted)
// list, exactly like hcxdumptool --filterlist_ap=<protect> --filtermode=1.

#include <stdbool.h>

#ifndef AUTOPCAP_DEAUTH_APP_FWD
#define AUTOPCAP_DEAUTH_APP_FWD
typedef struct AutoPcapApp AutoPcapApp;
#endif
typedef struct AutoPcapEngine AutoPcapEngine;

AutoPcapEngine* auto_pcap_engine_alloc(AutoPcapApp* app);
void auto_pcap_engine_free(AutoPcapEngine* engine);

// Snapshots current app settings + whitelist and starts the worker thread.
void auto_pcap_engine_start(AutoPcapEngine* engine);
// Signals stop and joins the worker.
void auto_pcap_engine_stop(AutoPcapEngine* engine);
bool auto_pcap_engine_is_running(AutoPcapEngine* engine);
