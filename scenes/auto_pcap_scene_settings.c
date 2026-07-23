#include "../auto_pcap_i.h"

static const uint32_t secs_values[] = {5, 8, 10, 12, 15, 20, 30, 45, 60};
static const char* const secs_text[] = {"5s", "8s", "10s", "12s", "15s", "20s", "30s", "45s", "60s"};
#define SECS_COUNT (sizeof(secs_values) / sizeof(secs_values[0]))

static const int32_t rssi_values[] = {-100, -90, -85, -80, -75, -70, -60};
static const char* const rssi_text[] = {"off", "-90", "-85", "-80", "-75", "-70", "-60"};
#define RSSI_COUNT (sizeof(rssi_values) / sizeof(rssi_values[0]))

static const uint32_t rounds_values[] = {0, 1, 2, 3, 5, 10};
static const char* const rounds_text[] = {"inf", "1", "2", "3", "5", "10"};
#define ROUNDS_COUNT (sizeof(rounds_values) / sizeof(rounds_values[0]))

static const char* const onoff_text[] = {"OFF", "ON"};
static const char* const uartch_text[] = {"USART 13/14", "LPUART 15/16"};

static const uint32_t baud_values[] = {115200, 230400};
static const char* const baud_text[] = {"115200", "230400"};
#define BAUD_COUNT (sizeof(baud_values) / sizeof(baud_values[0]))

static uint8_t find_u32(const uint32_t* arr, size_t n, uint32_t v) {
    for(size_t i = 0; i < n; i++)
        if(arr[i] == v) return (uint8_t)i;
    return 0;
}
static uint8_t find_i32(const int32_t* arr, size_t n, int32_t v) {
    for(size_t i = 0; i < n; i++)
        if(arr[i] == v) return (uint8_t)i;
    return 0;
}

static void save(AutoPcapApp* app) {
    auto_pcap_settings_save(app);
}

static void cb_scan(VariableItem* item) {
    AutoPcapApp* app = variable_item_get_context(item);
    uint8_t i = variable_item_get_current_value_index(item);
    app->settings.scan_secs = secs_values[i];
    variable_item_set_current_value_text(item, secs_text[i]);
    save(app);
}
static void cb_dwell(VariableItem* item) {
    AutoPcapApp* app = variable_item_get_context(item);
    uint8_t i = variable_item_get_current_value_index(item);
    app->settings.dwell_secs = secs_values[i];
    variable_item_set_current_value_text(item, secs_text[i]);
    save(app);
}
static void cb_force(VariableItem* item) {
    AutoPcapApp* app = variable_item_get_context(item);
    uint8_t i = variable_item_get_current_value_index(item);
    app->settings.force_deauth = (i == 1);
    variable_item_set_current_value_text(item, onoff_text[i]);
    save(app);
}
static void cb_pcap(VariableItem* item) {
    AutoPcapApp* app = variable_item_get_context(item);
    uint8_t i = variable_item_get_current_value_index(item);
    app->settings.save_pcap = (i == 1);
    variable_item_set_current_value_text(item, onoff_text[i]);
    save(app);
}
static void cb_rssi(VariableItem* item) {
    AutoPcapApp* app = variable_item_get_context(item);
    uint8_t i = variable_item_get_current_value_index(item);
    app->settings.min_rssi = rssi_values[i];
    variable_item_set_current_value_text(item, rssi_text[i]);
    save(app);
}
static void cb_hidden(VariableItem* item) {
    AutoPcapApp* app = variable_item_get_context(item);
    uint8_t i = variable_item_get_current_value_index(item);
    app->settings.attack_hidden = (i == 1);
    variable_item_set_current_value_text(item, onoff_text[i]);
    save(app);
}
static void cb_chirp(VariableItem* item) {
    AutoPcapApp* app = variable_item_get_context(item);
    uint8_t i = variable_item_get_current_value_index(item);
    app->settings.chirp = (i == 1);
    variable_item_set_current_value_text(item, onoff_text[i]);
    save(app);
}
static void cb_rounds(VariableItem* item) {
    AutoPcapApp* app = variable_item_get_context(item);
    uint8_t i = variable_item_get_current_value_index(item);
    app->settings.max_rounds = rounds_values[i];
    variable_item_set_current_value_text(item, rounds_text[i]);
    save(app);
}
static void cb_uartch(VariableItem* item) {
    AutoPcapApp* app = variable_item_get_context(item);
    uint8_t i = variable_item_get_current_value_index(item);
    app->settings.uart_channel = i;
    variable_item_set_current_value_text(item, uartch_text[i]);
    save(app);
    auto_pcap_uart_apply(app); // re-open the link on the new pins immediately
}
static void cb_baud(VariableItem* item) {
    AutoPcapApp* app = variable_item_get_context(item);
    uint8_t i = variable_item_get_current_value_index(item);
    app->settings.uart_baud = baud_values[i];
    variable_item_set_current_value_text(item, baud_text[i]);
    save(app);
    auto_pcap_uart_apply(app); // re-open the link at the new baud immediately
}

void auto_pcap_scene_settings_on_enter(void* context) {
    AutoPcapApp* app = context;
    VariableItemList* list = app->var_item_list;
    variable_item_list_reset(list);

    VariableItem* item;
    uint8_t idx;

    idx = find_u32(secs_values, SECS_COUNT, app->settings.scan_secs);
    item = variable_item_list_add(list, "Scan time", SECS_COUNT, cb_scan, app);
    variable_item_set_current_value_index(item, idx);
    variable_item_set_current_value_text(item, secs_text[idx]);

    idx = find_u32(secs_values, SECS_COUNT, app->settings.dwell_secs);
    item = variable_item_list_add(list, "Attack/ch time", SECS_COUNT, cb_dwell, app);
    variable_item_set_current_value_index(item, idx);
    variable_item_set_current_value_text(item, secs_text[idx]);

    idx = app->settings.force_deauth ? 1 : 0;
    item = variable_item_list_add(list, "Deauth (else passive)", 2, cb_force, app);
    variable_item_set_current_value_index(item, idx);
    variable_item_set_current_value_text(item, onoff_text[idx]);

    idx = app->settings.save_pcap ? 1 : 0;
    item = variable_item_list_add(list, "Save PCAP", 2, cb_pcap, app);
    variable_item_set_current_value_index(item, idx);
    variable_item_set_current_value_text(item, onoff_text[idx]);

    idx = find_i32(rssi_values, RSSI_COUNT, app->settings.min_rssi);
    item = variable_item_list_add(list, "Min RSSI", RSSI_COUNT, cb_rssi, app);
    variable_item_set_current_value_index(item, idx);
    variable_item_set_current_value_text(item, rssi_text[idx]);

    idx = app->settings.attack_hidden ? 1 : 0;
    item = variable_item_list_add(list, "Target hidden APs", 2, cb_hidden, app);
    variable_item_set_current_value_index(item, idx);
    variable_item_set_current_value_text(item, onoff_text[idx]);

    idx = app->settings.chirp ? 1 : 0;
    item = variable_item_list_add(list, "Chirp on capture", 2, cb_chirp, app);
    variable_item_set_current_value_index(item, idx);
    variable_item_set_current_value_text(item, onoff_text[idx]);

    idx = find_u32(rounds_values, ROUNDS_COUNT, app->settings.max_rounds);
    item = variable_item_list_add(list, "Round limit", ROUNDS_COUNT, cb_rounds, app);
    variable_item_set_current_value_index(item, idx);
    variable_item_set_current_value_text(item, rounds_text[idx]);

    // ---- ESP board link (must match your Marauder build + board wiring) ----
    idx = app->settings.uart_channel ? 1 : 0;
    item = variable_item_list_add(list, "ESP UART pins", 2, cb_uartch, app);
    variable_item_set_current_value_index(item, idx);
    variable_item_set_current_value_text(item, uartch_text[idx]);

    idx = find_u32(baud_values, BAUD_COUNT, app->settings.uart_baud);
    item = variable_item_list_add(list, "ESP baud", BAUD_COUNT, cb_baud, app);
    variable_item_set_current_value_index(item, idx);
    variable_item_set_current_value_text(item, baud_text[idx]);

    view_dispatcher_switch_to_view(app->view_dispatcher, AutoPcapViewVarItemList);
}

bool auto_pcap_scene_settings_on_event(void* context, SceneManagerEvent event) {
    UNUSED(context);
    UNUSED(event);
    return false;
}

void auto_pcap_scene_settings_on_exit(void* context) {
    AutoPcapApp* app = context;
    variable_item_list_reset(app->var_item_list);
    auto_pcap_settings_save(app);
}
