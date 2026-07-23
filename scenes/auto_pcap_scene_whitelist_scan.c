#include "../auto_pcap_i.h"

// Whitelist "scan & pick": scan the air, list SSIDs, tap to toggle each into or
// out of the protected whitelist — no typing needed.

#define WLSCAN_WAIT_INDEX 0xFFF1
#define WLSCAN_RESCAN_INDEX 0xFFF2

static void auto_pcap_wlscan_cb(void* context, uint32_t index) {
    AutoPcapApp* app = context;
    view_dispatcher_send_custom_event(app->view_dispatcher, index);
}

static void build_scanning(AutoPcapApp* app) {
    Submenu* submenu = app->submenu;
    submenu_reset(submenu);
    submenu_set_header(submenu, "Scanning air...");
    submenu_add_item(submenu, "(please wait)", WLSCAN_WAIT_INDEX, auto_pcap_wlscan_cb, app);
}

static void build_results(AutoPcapApp* app, int select_ssid_index) {
    Submenu* submenu = app->submenu;
    submenu_reset(submenu);

    char header[32];
    snprintf(header, sizeof(header), "Tap to protect (%d)", app->scan_count);
    submenu_set_header(submenu, header);

    submenu_add_item(submenu, "> Rescan", WLSCAN_RESCAN_INDEX, auto_pcap_wlscan_cb, app);

    for(int i = 0; i < app->scan_count; i++) {
        const char* ssid = app->scan_results[i].ssid;
        bool protectedd = auto_pcap_whitelist_index_of(app->whitelist, ssid) >= 0;
        char label[AUTOPCAP_AP_SSID_MAX + 6];
        snprintf(label, sizeof(label), "[%c] %s", protectedd ? '*' : ' ', ssid);
        submenu_add_item(submenu, label, (uint32_t)i, auto_pcap_wlscan_cb, app);
    }

    // keep the cursor on the row the user just toggled (row 0 is Rescan)
    if(select_ssid_index >= 0 && select_ssid_index < app->scan_count) {
        submenu_set_selected_item(submenu, select_ssid_index + 1);
    }
}

void auto_pcap_scene_whitelist_scan_on_enter(void* context) {
    AutoPcapApp* app = context;
    build_scanning(app);
    view_dispatcher_switch_to_view(app->view_dispatcher, AutoPcapViewSubmenu);
    auto_pcap_scan_start(app);
}

bool auto_pcap_scene_whitelist_scan_on_event(void* context, SceneManagerEvent event) {
    AutoPcapApp* app = context;
    bool consumed = false;

    if(event.type == SceneManagerEventTypeCustom) {
        if(event.event == AutoPcapCustomEventScanDone) {
            build_results(app, -1);
            consumed = true;
        } else if(event.event == WLSCAN_RESCAN_INDEX) {
            build_scanning(app);
            auto_pcap_scan_start(app);
            consumed = true;
        } else if(event.event == WLSCAN_WAIT_INDEX) {
            consumed = true; // ignore taps while scanning
        } else if((int)event.event >= 0 && (int)event.event < app->scan_count) {
            const char* ssid = app->scan_results[event.event].ssid;
            int idx = auto_pcap_whitelist_index_of(app->whitelist, ssid);
            if(idx >= 0) {
                auto_pcap_whitelist_remove(app->whitelist, idx);
            } else {
                auto_pcap_whitelist_add(app->whitelist, ssid);
            }
            auto_pcap_whitelist_save(app->whitelist, app->storage, AUTOPCAP_WHITELIST_PATH);
            build_results(app, (int)event.event);
            consumed = true;
        }
    }
    return consumed;
}

void auto_pcap_scene_whitelist_scan_on_exit(void* context) {
    AutoPcapApp* app = context;
    auto_pcap_scan_stop(app);
    submenu_reset(app->submenu);
}
