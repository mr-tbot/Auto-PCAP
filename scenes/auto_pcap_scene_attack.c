#include "../auto_pcap_i.h"

void auto_pcap_scene_attack_on_enter(void* context) {
    AutoPcapApp* app = context;

    auto_pcap_console_clear(app);
    // Fallback: if we somehow got here without a named session, make one.
    if(app->session_dir[0] == '\0') auto_pcap_session_begin(app, NULL);
    auto_pcap_console_printf(app, "%s\n", app->session_name);
    if(auto_pcap_whitelist_count(app->whitelist) == 0) {
        auto_pcap_console_append(app, "WL EMPTY: all APs\nare targets. BACK\nto abort.\n");
    }

    auto_pcap_attack_view_reset(app->attack_view);
    auto_pcap_attack_view_update(
        app->attack_view, furi_string_get_cstr(app->console), app->session_pcap_count);

    app->attack_view_active = true;
    view_dispatcher_switch_to_view(app->view_dispatcher, AutoPcapViewAttack);

    auto_pcap_engine_start(app->engine);
}

bool auto_pcap_scene_attack_on_event(void* context, SceneManagerEvent event) {
    UNUSED(context);
    UNUSED(event);
    return false;
}

void auto_pcap_scene_attack_on_exit(void* context) {
    AutoPcapApp* app = context;
    app->attack_view_active = false;
    auto_pcap_engine_stop(app->engine);
    // ensure the board isn't left attacking
    auto_pcap_uart_tx_str(app->uart, "stopscan\n");
}
