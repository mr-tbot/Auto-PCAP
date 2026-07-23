#include "../auto_pcap_i.h"
#include "auto_pcap_parser.h"
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

static bool ssid_ci_equal(const char* a, const char* b) {
    while(*a && *b) {
        if(tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
        a++;
        b++;
    }
    return *a == *b;
}

// One-shot air scan used by the whitelist "scan & pick" screen. Same UART /
// rx-accum / parser path the engine uses, but it only scans + lists (never
// attacks) and hands a deduped SSID list back to the scene.

static bool scan_sleep(AutoPcapApp* app, uint32_t ms) {
    const uint32_t step = 100;
    for(uint32_t e = 0; e < ms; e += step) {
        if(!app->scan_running) return false;
        furi_delay_ms(step);
    }
    return app->scan_running;
}

static int32_t scan_thread(void* context) {
    AutoPcapApp* app = context;

    AutoPcapApRecord* tmp = malloc(sizeof(AutoPcapApRecord) * AUTOPCAP_AP_MAX);
    char* rxbuf = malloc(AUTOPCAP_RX_ACCUM_SIZE + 1);
    if(!tmp || !rxbuf) {
        free(tmp);
        free(rxbuf);
        app->scan_count = 0;
        app->scan_done = true;
        app->scan_running = false;
        view_dispatcher_send_custom_event(app->view_dispatcher, AutoPcapCustomEventScanDone);
        return 0;
    }

    uint32_t scan_secs = app->settings.scan_secs;
    if(scan_secs < 5) scan_secs = 5;

    // A prior attack session may have left the RX router stuck in pcap mode;
    // clear it so this scan's list output actually reaches the parser.
    auto_pcap_uart_force_text_mode(app->uart);

    auto_pcap_uart_tx_str(app->uart, "stopscan\n");
    furi_delay_ms(300);
    auto_pcap_uart_tx_str(app->uart, "clearlist -a\n");
    furi_delay_ms(300);
    auto_pcap_uart_tx_str(app->uart, "scanall\n");
    scan_sleep(app, scan_secs * 1000);
    auto_pcap_uart_tx_str(app->uart, "stopscan\n");
    furi_delay_ms(500);

    auto_pcap_uart_force_text_mode(app->uart);
    auto_pcap_rx_accum_clear(app);
    auto_pcap_uart_tx_str(app->uart, "list -a\n");
    scan_sleep(app, 2200);
    auto_pcap_rx_accum_snapshot(app, rxbuf, AUTOPCAP_RX_ACCUM_SIZE + 1);

    int n = auto_pcap_parse_ap_list(rxbuf, tmp, AUTOPCAP_AP_MAX);

    // dedup by SSID (case-insensitive), skip hidden/empty
    int out = 0;
    for(int i = 0; i < n && out < AUTOPCAP_AP_MAX; i++) {
        if(tmp[i].ssid[0] == '\0') continue;
        bool dup = false;
        for(int j = 0; j < out; j++) {
            if(ssid_ci_equal(app->scan_results[j].ssid, tmp[i].ssid)) {
                dup = true;
                break;
            }
        }
        if(!dup) app->scan_results[out++] = tmp[i];
    }
    app->scan_count = out;

    free(tmp);
    free(rxbuf);

    app->scan_done = true;
    app->scan_running = false;
    view_dispatcher_send_custom_event(app->view_dispatcher, AutoPcapCustomEventScanDone);
    return 0;
}

void auto_pcap_scan_start(AutoPcapApp* app) {
    if(app->scan_running) return;
    app->scan_running = true;
    app->scan_done = false;
    app->scan_count = 0;
    app->scan_thread = furi_thread_alloc();
    furi_thread_set_name(app->scan_thread, "AutoPcapScan");
    furi_thread_set_stack_size(app->scan_thread, 2048);
    furi_thread_set_context(app->scan_thread, app);
    furi_thread_set_callback(app->scan_thread, scan_thread);
    furi_thread_start(app->scan_thread);
}

void auto_pcap_scan_stop(AutoPcapApp* app) {
    app->scan_running = false;
    if(app->scan_thread) {
        furi_thread_join(app->scan_thread);
        furi_thread_free(app->scan_thread);
        app->scan_thread = NULL;
    }
    // best effort: make sure the board isn't left scanning
    if(app->uart) auto_pcap_uart_tx_str(app->uart, "stopscan\n");
}
