#include "../auto_pcap_i.h"

// Prompt for a session name (default "Scan_N", editable), begin the session,
// then start the attack. PCAPs for this run land in pcaps/<name>/.

static void auto_pcap_session_name_result(void* context) {
    AutoPcapApp* app = context;
    auto_pcap_session_begin(app, app->text_input_store);
    scene_manager_next_scene(app->scene_manager, AutoPcapSceneAttack);
}

void auto_pcap_scene_session_name_on_enter(void* context) {
    AutoPcapApp* app = context;

    auto_pcap_session_default_name(
        app, app->text_input_store, AUTOPCAP_TEXT_INPUT_STORE_SIZE);

    text_input_reset(app->text_input);
    text_input_set_header_text(app->text_input, "Name this capture session");
    text_input_set_result_callback(
        app->text_input,
        auto_pcap_session_name_result,
        app,
        app->text_input_store,
        AUTOPCAP_TEXT_INPUT_STORE_SIZE,
        false); // keep the default name, editable

    view_dispatcher_switch_to_view(app->view_dispatcher, AutoPcapViewTextInput);
}

bool auto_pcap_scene_session_name_on_event(void* context, SceneManagerEvent event) {
    UNUSED(context);
    UNUSED(event);
    return false;
}

void auto_pcap_scene_session_name_on_exit(void* context) {
    AutoPcapApp* app = context;
    text_input_reset(app->text_input);
}
