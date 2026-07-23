#include "../auto_pcap_i.h"

void auto_pcap_scene_about_on_enter(void* context) {
    AutoPcapApp* app = context;
    Widget* widget = app->widget;
    widget_reset(widget);

    widget_add_text_scroll_element(
        widget,
        0,
        0,
        128,
        64,
        "Auto-PCAP\n"
        "Auto whitelist-aware deauth +\n"
        "handshake capture.\n\n"
        "Needs an ESP32 dev board on\n"
        "the GPIO header running\n"
        "Marauder FW >= 0.13.7.\n\n"
        "Each round: scanap -> list -a\n"
        "-> select every AP NOT on the\n"
        "whitelist -> sniffpmkid -d -l\n"
        "per channel (targeted deauth +\n"
        "EAPOL/PMKID capture). PCAPs ->\n"
        "/apps_data/auto_pcap/pcaps\n\n"
        "Whitelisted SSIDs are never\n"
        "deauthed. 2.4GHz only (ESP32).\n\n"
        "Authorized testing only.\n"
        "Port of the Shadow-Apple\n"
        "hcxdumptool workflow. UART +\n"
        "pcap code adapted from the\n"
        "GPLv3 wifi-marauder companion\n"
        "by 0xchocolate.");

    view_dispatcher_switch_to_view(app->view_dispatcher, AutoPcapViewWidget);
}

bool auto_pcap_scene_about_on_event(void* context, SceneManagerEvent event) {
    UNUSED(context);
    UNUSED(event);
    return false;
}

void auto_pcap_scene_about_on_exit(void* context) {
    AutoPcapApp* app = context;
    widget_reset(app->widget);
}
