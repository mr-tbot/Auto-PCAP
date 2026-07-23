#include "../auto_pcap_i.h"

static void auto_pcap_wl_add_result_cb(void* context) {
    AutoPcapApp* app = context;
    if(app->text_input_store[0] != '\0') {
        auto_pcap_whitelist_add(app->whitelist, app->text_input_store);
        auto_pcap_whitelist_save(app->whitelist, app->storage, AUTOPCAP_WHITELIST_PATH);
    }
    scene_manager_previous_scene(app->scene_manager);
}

void auto_pcap_scene_whitelist_add_on_enter(void* context) {
    AutoPcapApp* app = context;

    app->text_input_store[0] = '\0';
    text_input_reset(app->text_input);
    text_input_set_header_text(app->text_input, "Protected SSID (name or Corp-*)");
    text_input_set_result_callback(
        app->text_input,
        auto_pcap_wl_add_result_cb,
        app,
        app->text_input_store,
        AUTOPCAP_TEXT_INPUT_STORE_SIZE,
        true);

    view_dispatcher_switch_to_view(app->view_dispatcher, AutoPcapViewTextInput);
}

bool auto_pcap_scene_whitelist_add_on_event(void* context, SceneManagerEvent event) {
    UNUSED(context);
    UNUSED(event);
    return false;
}

void auto_pcap_scene_whitelist_add_on_exit(void* context) {
    AutoPcapApp* app = context;
    text_input_reset(app->text_input);
}
