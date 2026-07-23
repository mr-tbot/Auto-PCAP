#include "../auto_pcap_i.h"

typedef enum {
    StartItemAttack,
    StartItemWhitelist,
    StartItemCaptures,
    StartItemSettings,
    StartItemAbout,
} StartItem;

static void auto_pcap_start_submenu_cb(void* context, uint32_t index) {
    AutoPcapApp* app = context;
    view_dispatcher_send_custom_event(app->view_dispatcher, index);
}

void auto_pcap_scene_start_on_enter(void* context) {
    AutoPcapApp* app = context;
    Submenu* submenu = app->submenu;
    submenu_reset(submenu);
    submenu_set_header(submenu, "Auto-PCAP");

    submenu_add_item(
        submenu, "Start Auto Attack", StartItemAttack, auto_pcap_start_submenu_cb, app);
    submenu_add_item(submenu, "Whitelist (protected)", StartItemWhitelist, auto_pcap_start_submenu_cb, app);
    submenu_add_item(submenu, "Captures", StartItemCaptures, auto_pcap_start_submenu_cb, app);
    submenu_add_item(submenu, "Settings", StartItemSettings, auto_pcap_start_submenu_cb, app);
    submenu_add_item(submenu, "About", StartItemAbout, auto_pcap_start_submenu_cb, app);

    submenu_set_selected_item(
        submenu, scene_manager_get_scene_state(app->scene_manager, AutoPcapSceneStart));

    view_dispatcher_switch_to_view(app->view_dispatcher, AutoPcapViewSubmenu);
}

bool auto_pcap_scene_start_on_event(void* context, SceneManagerEvent event) {
    AutoPcapApp* app = context;
    bool consumed = false;

    if(event.type == SceneManagerEventTypeCustom) {
        scene_manager_set_scene_state(app->scene_manager, AutoPcapSceneStart, event.event);
        switch(event.event) {
        case StartItemAttack:
            // name the session first, then start
            scene_manager_next_scene(app->scene_manager, AutoPcapSceneSessionName);
            consumed = true;
            break;
        case StartItemWhitelist:
            scene_manager_next_scene(app->scene_manager, AutoPcapSceneWhitelist);
            consumed = true;
            break;
        case StartItemCaptures:
            scene_manager_next_scene(app->scene_manager, AutoPcapSceneCaptures);
            consumed = true;
            break;
        case StartItemSettings:
            scene_manager_next_scene(app->scene_manager, AutoPcapSceneSettings);
            consumed = true;
            break;
        case StartItemAbout:
            scene_manager_next_scene(app->scene_manager, AutoPcapSceneAbout);
            consumed = true;
            break;
        default:
            break;
        }
    }
    return consumed;
}

void auto_pcap_scene_start_on_exit(void* context) {
    AutoPcapApp* app = context;
    submenu_reset(app->submenu);
}
