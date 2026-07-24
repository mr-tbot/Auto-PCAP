#include "auto_pcap_i.h"
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

// ============================ console helpers ============================

void auto_pcap_console_clear(AutoPcapApp* app) {
    furi_mutex_acquire(app->console_mutex, FuriWaitForever);
    furi_string_reset(app->console);
    app->console_dirty = true;
    furi_mutex_release(app->console_mutex);
}

static void console_trim_locked(AutoPcapApp* app) {
    // Keep the console buffer bounded; drop from the front at a line boundary.
    size_t len = furi_string_size(app->console);
    if(len <= AUTOPCAP_CONSOLE_STORE_SIZE) return;
    size_t drop = len - (AUTOPCAP_CONSOLE_STORE_SIZE * 3 / 4);
    // advance drop to next newline so we don't cut a line mid-way
    const char* s = furi_string_get_cstr(app->console);
    while(drop < len && s[drop] != '\n') drop++;
    if(drop < len) drop++;
    furi_string_right(app->console, drop);
}

void auto_pcap_console_append(AutoPcapApp* app, const char* str) {
    if(!str) return;
    furi_mutex_acquire(app->console_mutex, FuriWaitForever);
    furi_string_cat_str(app->console, str);
    console_trim_locked(app);
    app->console_dirty = true;
    furi_mutex_release(app->console_mutex);
}

void auto_pcap_console_printf(AutoPcapApp* app, const char* fmt, ...) {
    char buf[256];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    auto_pcap_console_append(app, buf);
}

// ============================ rx accumulation ============================

void auto_pcap_rx_accum_clear(AutoPcapApp* app) {
    furi_mutex_acquire(app->rx_mutex, FuriWaitForever);
    furi_string_reset(app->rx_accum);
    furi_mutex_release(app->rx_mutex);
}

static void rx_accum_append(AutoPcapApp* app, const char* data, size_t len) {
    furi_mutex_acquire(app->rx_mutex, FuriWaitForever);
    for(size_t i = 0; i < len; i++) furi_string_push_back(app->rx_accum, data[i]);
    size_t sz = furi_string_size(app->rx_accum);
    if(sz > AUTOPCAP_RX_ACCUM_SIZE) {
        furi_string_right(app->rx_accum, sz - AUTOPCAP_RX_ACCUM_SIZE);
    }
    furi_mutex_release(app->rx_mutex);
}

void auto_pcap_rx_accum_snapshot(AutoPcapApp* app, char* dst, size_t dst_size) {
    furi_mutex_acquire(app->rx_mutex, FuriWaitForever);
    strncpy(dst, furi_string_get_cstr(app->rx_accum), dst_size - 1);
    dst[dst_size - 1] = '\0';
    furi_mutex_release(app->rx_mutex);
}

// ============================ uart callbacks ============================

// Short two-note "chirp" + green blink + tiny vibro when a handshake lands.
static const NotificationSequence sequence_capture_chirp = {
    &message_vibro_on,
    &message_green_255,
    &message_note_c7,
    &message_delay_50,
    &message_note_e7,
    &message_delay_50,
    &message_sound_off,
    &message_green_0,
    &message_vibro_off,
    NULL,
};

void auto_pcap_close_pcap(AutoPcapApp* app) {
    if(app->is_writing_pcap) {
        // A file is only ever opened once real packets arrived (handle_rx_pcap
        // stages the header first), so an open file always has more than the bare
        // 24-byte pcap header -> it's a real capture worth counting.
        storage_file_close(app->capture_file);
        app->is_writing_pcap = false;
        app->session_pcap_count++;
        auto_pcap_console_printf(
            app,
            "  [+capture #%lu  %lu bytes]\n",
            (unsigned long)app->session_pcap_count,
            (unsigned long)app->pcap_bytes);
        if(app->settings.chirp) {
            notification_message(app->notifications, &sequence_capture_chirp);
        }
    } else if(app->pcap_stage_len > 0) {
        // Window streamed only the pcap header (no frame). No file was created,
        // so there is nothing to save or delete -> just note it.
        auto_pcap_console_printf(
            app, "  [pcap empty: %u b, no handshake]\n", (unsigned)app->pcap_stage_len);
    }
    app->pcap_bytes = 0;
    app->pcap_stage_len = 0;
}

static void auto_pcap_handle_rx_data(uint8_t* buf, size_t len, void* context) {
    AutoPcapApp* app = context;
    // Any console text after a pcap block signals the capture ended.
    auto_pcap_close_pcap(app);

    // Append to console in small NUL-terminated chunks (keep the rx-thread
    // stack small) and to the parse accumulator raw.
    char chunk[129];
    size_t off = 0;
    while(off < len) {
        size_t n = len - off;
        if(n > sizeof(chunk) - 1) n = sizeof(chunk) - 1;
        memcpy(chunk, buf + off, n);
        chunk[n] = '\0';
        auto_pcap_console_append(app, chunk);
        off += n;
    }
    rx_accum_append(app, (const char*)buf, len);
}

static void auto_pcap_handle_rx_pcap(uint8_t* buf, size_t len, void* context) {
    AutoPcapApp* app = context;

    // Already streaming a real capture: append straight to the open file.
    if(app->is_writing_pcap) {
        uint16_t written = storage_file_write(app->capture_file, buf, len);
        app->pcap_bytes += written;
        return;
    }

    // Not open yet. The board emits the 24-byte pcap global header at the start
    // of every "sniffpmkid -serial" window, even when it captures no frame. Stage
    // bytes and only create a file once we pass the header, so empty windows never
    // litter the SD with 24-byte junk pcaps. Staging tops out at 25 (we open the
    // moment we exceed 24), so pcap_stage[32] can never overflow.
    size_t off = 0;
    while(off < len) {
        app->pcap_stage[app->pcap_stage_len++] = buf[off++];
        if(app->pcap_stage_len > 24) {
            const char* dir =
                app->session_dir[0] ? app->session_dir : AUTOPCAP_APP_FOLDER_PCAPS;
            if(!sequential_file_open(app->storage, app->capture_file, dir, "hs", "pcap")) {
                auto_pcap_console_append(app, "  [pcap open FAILED - SD?]\n");
                app->pcap_stage_len = 0;
                return;
            }
            app->is_writing_pcap = true;
            app->pcap_bytes = 0;
            // Proof the board is streaming a real capture (a [BUF/BEGIN] plus
            // more than the header arrived). Never printed for header-only windows.
            auto_pcap_console_append(app, "  [pcap stream opened]\n");
            uint16_t w =
                storage_file_write(app->capture_file, app->pcap_stage, app->pcap_stage_len);
            app->pcap_bytes += w;
            app->pcap_stage_len = 0;
            if(off < len) {
                uint16_t w2 = storage_file_write(app->capture_file, buf + off, len - off);
                app->pcap_bytes += w2;
            }
            return;
        }
    }
}

// ============================ capture sessions ============================

void auto_pcap_session_default_name(AutoPcapApp* app, char* out, size_t out_size) {
    // Next unused Scan_N by scanning existing session folders under pcaps/.
    int max_n = 0;
    File* dir = storage_file_alloc(app->storage);
    if(storage_dir_open(dir, AUTOPCAP_APP_FOLDER_PCAPS)) {
        FileInfo info;
        char name[128];
        while(storage_dir_read(dir, &info, name, sizeof(name))) {
            if(!(info.flags & FSF_DIRECTORY)) continue;
            if(strncmp(name, "Scan_", 5) == 0) {
                int n = atoi(name + 5);
                if(n > max_n) max_n = n;
            }
        }
        storage_dir_close(dir);
    }
    storage_file_free(dir);
    snprintf(out, out_size, "Scan_%d", max_n + 1);
}

void auto_pcap_session_begin(AutoPcapApp* app, const char* name) {
    // sanitize: blank -> a default
    if(!name || name[0] == '\0') {
        auto_pcap_session_default_name(app, app->session_name, sizeof(app->session_name));
    } else {
        strncpy(app->session_name, name, sizeof(app->session_name) - 1);
        app->session_name[sizeof(app->session_name) - 1] = '\0';
        // keep it filesystem-safe
        for(char* p = app->session_name; *p; p++) {
            char c = *p;
            bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '_' || c == '-' || c == ' ';
            if(!ok) *p = '_';
        }
    }
    snprintf(
        app->session_dir,
        sizeof(app->session_dir),
        "%s/%s",
        AUTOPCAP_APP_FOLDER_PCAPS,
        app->session_name);
    storage_simply_mkdir(app->storage, AUTOPCAP_APP_FOLDER_PCAPS);
    storage_simply_mkdir(app->storage, app->session_dir);
    app->session_pcap_count = 0;
}

// ============================ settings persistence ============================

void auto_pcap_settings_default(AutoPcapSettings* s) {
    s->scan_secs = 12;
    s->dwell_secs = 12;
    s->max_rounds = 0;
    s->min_rssi = -85;
    s->force_deauth = true;
    s->save_pcap = true;
    s->attack_hidden = false;
    // Default to what the common "[ESP32] WiFi Marauder" companion uses on the
    // official dev board: USART pins 13/14 @ 115200. Adjust in Settings if the
    // board is wired to LPUART (15/16) or the Marauder build runs 230400 (mayhem).
    s->uart_channel = 0; // USART
    s->uart_baud = 115200;
    s->chirp = true;
}

bool auto_pcap_settings_save(AutoPcapApp* app) {
    File* f = storage_file_alloc(app->storage);
    bool ok = false;
    if(storage_file_open(f, AUTOPCAP_SETTINGS_PATH, FSAM_WRITE, FSOM_CREATE_ALWAYS)) {
        char buf[256];
        int len = snprintf(
            buf,
            sizeof(buf),
            "scan_secs=%lu\ndwell_secs=%lu\nmax_rounds=%lu\nmin_rssi=%ld\n"
            "force_deauth=%d\nsave_pcap=%d\nattack_hidden=%d\n"
            "uart_channel=%d\nuart_baud=%lu\nchirp=%d\n",
            (unsigned long)app->settings.scan_secs,
            (unsigned long)app->settings.dwell_secs,
            (unsigned long)app->settings.max_rounds,
            (long)app->settings.min_rssi,
            app->settings.force_deauth ? 1 : 0,
            app->settings.save_pcap ? 1 : 0,
            app->settings.attack_hidden ? 1 : 0,
            (int)app->settings.uart_channel,
            (unsigned long)app->settings.uart_baud,
            app->settings.chirp ? 1 : 0);
        storage_file_write(f, buf, len);
        ok = true;
    }
    storage_file_close(f);
    storage_file_free(f);
    return ok;
}

bool auto_pcap_settings_load(AutoPcapApp* app) {
    auto_pcap_settings_default(&app->settings);
    File* f = storage_file_alloc(app->storage);
    if(!storage_file_open(f, AUTOPCAP_SETTINGS_PATH, FSAM_READ, FSOM_OPEN_EXISTING)) {
        storage_file_free(f);
        return false;
    }
    char buf[512];
    uint16_t r = storage_file_read(f, buf, sizeof(buf) - 1);
    buf[r] = '\0';
    storage_file_close(f);
    storage_file_free(f);

    // very small key=value parser (no strtok/atol — those are disabled in the API)
    char* p = buf;
    while(*p) {
        // isolate one line
        char* line = p;
        while(*p && *p != '\n' && *p != '\r') p++;
        if(*p) {
            *p = '\0';
            p++;
        }
        char* eq = strchr(line, '=');
        if(eq) {
            *eq = '\0';
            const char* key = line;
            long val = atoi(eq + 1);
            if(!strcmp(key, "scan_secs"))
                app->settings.scan_secs = (uint32_t)val;
            else if(!strcmp(key, "dwell_secs"))
                app->settings.dwell_secs = (uint32_t)val;
            else if(!strcmp(key, "max_rounds"))
                app->settings.max_rounds = (uint32_t)val;
            else if(!strcmp(key, "min_rssi"))
                app->settings.min_rssi = (int32_t)val;
            else if(!strcmp(key, "force_deauth"))
                app->settings.force_deauth = val != 0;
            else if(!strcmp(key, "save_pcap"))
                app->settings.save_pcap = val != 0;
            else if(!strcmp(key, "attack_hidden"))
                app->settings.attack_hidden = val != 0;
            else if(!strcmp(key, "uart_channel"))
                app->settings.uart_channel = (uint8_t)(val != 0 ? 1 : 0);
            else if(!strcmp(key, "uart_baud"))
                app->settings.uart_baud = (uint32_t)val;
            else if(!strcmp(key, "chirp"))
                app->settings.chirp = val != 0;
        }
    }
    return true;
}

// (Re)create the UART from current settings and re-wire the rx callbacks.
void auto_pcap_uart_apply(AutoPcapApp* app) {
    if(app->uart) {
        auto_pcap_uart_free(app->uart);
        app->uart = NULL;
    }
    app->uart = auto_pcap_uart_init(app);
    auto_pcap_uart_set_handle_rx_data_cb(app->uart, auto_pcap_handle_rx_data);
    auto_pcap_uart_set_handle_rx_pcap_cb(app->uart, auto_pcap_handle_rx_pcap);
}

// ============================ view dispatcher callbacks ============================

static bool auto_pcap_custom_event_callback(void* context, uint32_t event) {
    AutoPcapApp* app = context;
    return scene_manager_handle_custom_event(app->scene_manager, event);
}

static bool auto_pcap_back_event_callback(void* context) {
    AutoPcapApp* app = context;
    return scene_manager_handle_back_event(app->scene_manager);
}

static void auto_pcap_tick_event_callback(void* context) {
    AutoPcapApp* app = context;
    if(app->attack_view_active && app->console_dirty) {
        furi_mutex_acquire(app->console_mutex, FuriWaitForever);
        furi_string_set(app->console_render, app->console);
        app->console_dirty = false;
        furi_mutex_release(app->console_mutex);
        // Feed the attack view: last ~440 chars of log + live capture count.
        const char* full = furi_string_get_cstr(app->console_render);
        size_t len = strlen(full);
        const char* tail = len > 440 ? full + (len - 440) : full;
        auto_pcap_attack_view_update(app->attack_view, tail, app->session_pcap_count);
    }
}

// ============================ folders ============================

static void auto_pcap_make_folders(AutoPcapApp* app) {
    storage_simply_mkdir(app->storage, EXT_PATH("apps_data"));
    if(!storage_simply_mkdir(app->storage, AUTOPCAP_APP_FOLDER)) {
        // non-fatal
    }
    storage_simply_mkdir(app->storage, AUTOPCAP_APP_FOLDER_PCAPS);
}

// ============================ alloc / free ============================

static AutoPcapApp* auto_pcap_app_alloc(void) {
    AutoPcapApp* app = malloc(sizeof(AutoPcapApp));
    memset(app, 0, sizeof(AutoPcapApp));

    app->gui = furi_record_open(RECORD_GUI);
    app->dialogs = furi_record_open(RECORD_DIALOGS);
    app->notifications = furi_record_open(RECORD_NOTIFICATION);
    app->storage = furi_record_open(RECORD_STORAGE);
    app->capture_file = storage_file_alloc(app->storage);

    app->console = furi_string_alloc();
    app->console_render = furi_string_alloc();
    furi_string_reserve(app->console, AUTOPCAP_CONSOLE_STORE_SIZE + 512);
    app->console_mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->rx_accum = furi_string_alloc();
    furi_string_reserve(app->rx_accum, AUTOPCAP_RX_ACCUM_SIZE + 128);
    app->rx_mutex = furi_mutex_alloc(FuriMutexTypeNormal);

    app->view_dispatcher = view_dispatcher_alloc();
    app->scene_manager = scene_manager_alloc(&auto_pcap_scene_handlers, app);
    view_dispatcher_set_event_callback_context(app->view_dispatcher, app);
    view_dispatcher_set_custom_event_callback(app->view_dispatcher, auto_pcap_custom_event_callback);
    view_dispatcher_set_navigation_event_callback(app->view_dispatcher, auto_pcap_back_event_callback);
    view_dispatcher_set_tick_event_callback(app->view_dispatcher, auto_pcap_tick_event_callback, 200);
    view_dispatcher_attach_to_gui(app->view_dispatcher, app->gui, ViewDispatcherTypeFullscreen);

    app->submenu = submenu_alloc();
    view_dispatcher_add_view(
        app->view_dispatcher, AutoPcapViewSubmenu, submenu_get_view(app->submenu));

    app->var_item_list = variable_item_list_alloc();
    view_dispatcher_add_view(
        app->view_dispatcher,
        AutoPcapViewVarItemList,
        variable_item_list_get_view(app->var_item_list));

    app->text_box = text_box_alloc();
    view_dispatcher_add_view(
        app->view_dispatcher, AutoPcapViewConsole, text_box_get_view(app->text_box));

    app->text_input = text_input_alloc();
    view_dispatcher_add_view(
        app->view_dispatcher, AutoPcapViewTextInput, text_input_get_view(app->text_input));

    app->widget = widget_alloc();
    view_dispatcher_add_view(
        app->view_dispatcher, AutoPcapViewWidget, widget_get_view(app->widget));

    app->attack_view = auto_pcap_attack_view_alloc();
    view_dispatcher_add_view(
        app->view_dispatcher,
        AutoPcapViewAttack,
        auto_pcap_attack_view_get_view(app->attack_view));

    app->whitelist = auto_pcap_whitelist_alloc();
    app->engine = auto_pcap_engine_alloc(app);

    app->scan_results = malloc(sizeof(AutoPcapApRecord) * AUTOPCAP_AP_MAX);
    app->scan_thread = NULL;
    app->scan_running = false;
    app->scan_done = false;
    app->scan_count = 0;

    return app;
}

static void auto_pcap_app_free(AutoPcapApp* app) {
    furi_assert(app);

    auto_pcap_scan_stop(app);
    auto_pcap_engine_free(app->engine);
    // Stop the UART rx thread before touching the capture file it may write.
    if(app->uart) {
        auto_pcap_uart_free(app->uart);
        app->uart = NULL;
    }
    auto_pcap_close_pcap(app);

    view_dispatcher_remove_view(app->view_dispatcher, AutoPcapViewSubmenu);
    view_dispatcher_remove_view(app->view_dispatcher, AutoPcapViewVarItemList);
    view_dispatcher_remove_view(app->view_dispatcher, AutoPcapViewConsole);
    view_dispatcher_remove_view(app->view_dispatcher, AutoPcapViewTextInput);
    view_dispatcher_remove_view(app->view_dispatcher, AutoPcapViewWidget);
    view_dispatcher_remove_view(app->view_dispatcher, AutoPcapViewAttack);

    submenu_free(app->submenu);
    variable_item_list_free(app->var_item_list);
    text_box_free(app->text_box);
    text_input_free(app->text_input);
    widget_free(app->widget);
    auto_pcap_attack_view_free(app->attack_view);

    view_dispatcher_free(app->view_dispatcher);
    scene_manager_free(app->scene_manager);

    storage_file_free(app->capture_file);
    auto_pcap_whitelist_free(app->whitelist);
    if(app->scan_results) free(app->scan_results);

    furi_string_free(app->console);
    furi_string_free(app->console_render);
    furi_string_free(app->rx_accum);
    furi_mutex_free(app->console_mutex);
    furi_mutex_free(app->rx_mutex);

    furi_record_close(RECORD_GUI);
    furi_record_close(RECORD_STORAGE);
    furi_record_close(RECORD_DIALOGS);
    furi_record_close(RECORD_NOTIFICATION);

    free(app);
}

// ============================ entry point ============================

int32_t auto_pcap_app(void* p) {
    UNUSED(p);

    // Disable the expansion protocol so it doesn't fight us for the UART.
    Expansion* expansion = furi_record_open(RECORD_EXPANSION);
    expansion_disable(expansion);

    // Power the dev board over the GPIO 5V (OTG) rail.
    uint8_t attempts = 0;
    bool otg_was_enabled = furi_hal_power_is_otg_enabled();
    while(!furi_hal_power_is_otg_enabled() && attempts++ < 5) {
        furi_hal_power_enable_otg();
        furi_delay_ms(10);
    }
    furi_delay_ms(200);

    AutoPcapApp* app = auto_pcap_app_alloc();

    auto_pcap_make_folders(app);
    auto_pcap_settings_load(app);
    auto_pcap_whitelist_load(app->whitelist, app->storage, AUTOPCAP_WHITELIST_PATH);

    auto_pcap_uart_apply(app); // creates the UART from loaded settings + wires callbacks

    scene_manager_next_scene(app->scene_manager, AutoPcapSceneStart);
    view_dispatcher_run(app->view_dispatcher);

    auto_pcap_app_free(app);

    if(furi_hal_power_is_otg_enabled() && !otg_was_enabled) {
        furi_hal_power_disable_otg();
    }
    expansion_enable(expansion);
    furi_record_close(RECORD_EXPANSION);

    return 0;
}
