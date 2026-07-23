#include "../auto_pcap_i.h"

#define WL_ADD_INDEX 0xFFFF
#define WL_SCAN_INDEX 0xFFFE

static void auto_pcap_wl_submenu_cb(void* context, uint32_t index) {
    AutoPcapApp* app = context;
    view_dispatcher_send_custom_event(app->view_dispatcher, index);
}

static void auto_pcap_wl_build(AutoPcapApp* app) {
    Submenu* submenu = app->submenu;
    submenu_reset(submenu);
    submenu_set_header(submenu, "Protected SSIDs");

    submenu_add_item(
        submenu, "Scan & pick from air", WL_SCAN_INDEX, auto_pcap_wl_submenu_cb, app);
    submenu_add_item(submenu, "+ Type SSID", WL_ADD_INDEX, auto_pcap_wl_submenu_cb, app);

    int count = auto_pcap_whitelist_count(app->whitelist);
    for(int i = 0; i < count; i++) {
        const char* ssid = auto_pcap_whitelist_get(app->whitelist, i);
        // "x <ssid>" hints that selecting removes it
        char label[AUTOPCAP_WHITELIST_ENTRY_MAX + 4];
        snprintf(label, sizeof(label), "x %s", ssid);
        submenu_add_item(submenu, label, (uint32_t)i, auto_pcap_wl_submenu_cb, app);
    }
}

void auto_pcap_scene_whitelist_on_enter(void* context) {
    AutoPcapApp* app = context;
    auto_pcap_wl_build(app);
    view_dispatcher_switch_to_view(app->view_dispatcher, AutoPcapViewSubmenu);
}

bool auto_pcap_scene_whitelist_on_event(void* context, SceneManagerEvent event) {
    AutoPcapApp* app = context;
    bool consumed = false;

    if(event.type == SceneManagerEventTypeCustom) {
        if(event.event == WL_ADD_INDEX) {
            scene_manager_next_scene(app->scene_manager, AutoPcapSceneWhitelistAdd);
            consumed = true;
        } else if(event.event == WL_SCAN_INDEX) {
            scene_manager_next_scene(app->scene_manager, AutoPcapSceneWhitelistScan);
            consumed = true;
        } else {
            // remove entry at this index
            auto_pcap_whitelist_remove(app->whitelist, (int)event.event);
            auto_pcap_whitelist_save(app->whitelist, app->storage, AUTOPCAP_WHITELIST_PATH);
            auto_pcap_wl_build(app);
            consumed = true;
        }
    }
    return consumed;
}

void auto_pcap_scene_whitelist_on_exit(void* context) {
    AutoPcapApp* app = context;
    submenu_reset(app->submenu);
}
