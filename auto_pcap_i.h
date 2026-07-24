#pragma once

#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <gui/view_dispatcher.h>
#include <gui/scene_manager.h>
#include <gui/modules/submenu.h>
#include <gui/modules/variable_item_list.h>
#include <gui/modules/text_box.h>
#include <gui/modules/text_input.h>
#include <gui/modules/widget.h>
#include <storage/storage.h>
#include <dialogs/dialogs.h>
#include <expansion/expansion.h>
#include <notification/notification.h>
#include <notification/notification_messages.h>

#include "scenes/auto_pcap_scene.h"
#include "uart/auto_pcap_uart.h"
#include "whitelist/auto_pcap_whitelist.h"
#include "engine/auto_pcap_engine.h"
#include "engine/auto_pcap_parser.h"
#include "file/sequential_file.h"
#include "views/auto_pcap_attack_view.h"

#define AUTOPCAP_APP_FOLDER EXT_PATH("apps_data/auto_pcap")
#define AUTOPCAP_APP_FOLDER_PCAPS AUTOPCAP_APP_FOLDER "/pcaps"
#define AUTOPCAP_WHITELIST_PATH AUTOPCAP_APP_FOLDER "/whitelist.txt"
#define AUTOPCAP_SETTINGS_PATH AUTOPCAP_APP_FOLDER "/settings.txt"

#define AUTOPCAP_CONSOLE_STORE_SIZE (4096)
#define AUTOPCAP_RX_ACCUM_SIZE (8192)
#define AUTOPCAP_TEXT_INPUT_STORE_SIZE (64)

typedef enum {
    AutoPcapViewSubmenu,
    AutoPcapViewVarItemList,
    AutoPcapViewConsole,
    AutoPcapViewTextInput,
    AutoPcapViewWidget,
    AutoPcapViewAttack,
} AutoPcapView;

// Custom view-dispatcher events (kept above any submenu item index we use).
typedef enum {
    AutoPcapCustomEventScanDone = 0xF000,
} AutoPcapCustomEvent;

// Automation settings (persisted to settings.txt).
typedef struct {
    uint32_t scan_secs; // per-round AP scan duration
    uint32_t dwell_secs; // per-channel deauth+capture window
    uint32_t max_rounds; // 0 = loop forever
    int32_t min_rssi; // only target APs with rssi >= this (-100 disables)
    bool force_deauth; // true = deauth targets (-d -l); false = passive capture
    bool save_pcap; // stream handshakes to Flipper SD as pcap
    bool attack_hidden; // target hidden/empty-SSID APs
    // Link to the ESP32 dev board (must match the Marauder build + board wiring).
    uint8_t uart_channel; // 0 = USART (pins 13/14), 1 = LPUART (pins 15/16)
    uint32_t uart_baud; // 115200 or 230400
    bool chirp; // beep/vibrate when a handshake is captured
} AutoPcapSettings;

struct AutoPcapApp {
    Gui* gui;
    ViewDispatcher* view_dispatcher;
    SceneManager* scene_manager;
    Storage* storage;
    DialogsApp* dialogs;
    NotificationApp* notifications;

    Submenu* submenu;
    VariableItemList* var_item_list;
    TextBox* text_box;
    TextInput* text_input;
    Widget* widget;
    AutoPcapAttackView* attack_view;

    AutoPcapUart* uart;

    // Console (shared between engine + uart rx, rendered on tick)
    FuriString* console; // written by engine + uart thread (under console_mutex)
    FuriString* console_render; // GUI-thread-only snapshot handed to text_box
    FuriMutex* console_mutex;
    bool console_dirty;
    bool attack_view_active;

    // Raw rx accumulation used by the engine to parse "list -a"
    FuriString* rx_accum;
    FuriMutex* rx_mutex;

    // PCAP capture file
    File* capture_file;
    bool is_writing_pcap;
    uint32_t pcap_bytes;
    // Staging so a capture window that streams only the 24-byte pcap global
    // header (no frame) never creates a junk file on the SD.
    uint8_t pcap_stage[32];
    size_t pcap_stage_len;

    // Text input scratch (whitelist add)
    char text_input_store[AUTOPCAP_TEXT_INPUT_STORE_SIZE + 1];

    AutoPcapSettings settings;
    AutoPcapWhitelist* whitelist;
    AutoPcapEngine* engine;

    // whitelist scene selection bookkeeping
    int whitelist_selected_index;

    // One-shot "scan & pick" air scan (whitelist builder)
    AutoPcapApRecord* scan_results; // dedup'd APs from the last scan
    int scan_count;
    volatile bool scan_running;
    volatile bool scan_done;
    FuriThread* scan_thread;

    // Capture session: pcaps land in pcaps/<session_name>/, counted live
    char session_name[AUTOPCAP_TEXT_INPUT_STORE_SIZE + 1];
    char session_dir[160];
    volatile uint32_t session_pcap_count;
    char selected_capture[AUTOPCAP_TEXT_INPUT_STORE_SIZE + 1]; // for the files browser
};

// ---- console helpers (implemented in auto_pcap.c) ----
void auto_pcap_console_clear(AutoPcapApp* app);
void auto_pcap_console_append(AutoPcapApp* app, const char* str);
void auto_pcap_console_printf(AutoPcapApp* app, const char* fmt, ...);

// Close the in-flight pcap capture file (if any), counting it as a capture when
// it holds real packets (>24 bytes). Safe to call when nothing is open. The
// engine calls this at each capture boundary so counts land promptly instead of
// waiting for the next line of console text to flush them.
void auto_pcap_close_pcap(AutoPcapApp* app);

// ---- rx accumulation helpers (for the engine) ----
void auto_pcap_rx_accum_clear(AutoPcapApp* app);
// Copies current accumulation into dst (NUL-terminated, up to dst_size).
void auto_pcap_rx_accum_snapshot(AutoPcapApp* app, char* dst, size_t dst_size);

// settings persistence
void auto_pcap_settings_default(AutoPcapSettings* s);
bool auto_pcap_settings_load(AutoPcapApp* app);
bool auto_pcap_settings_save(AutoPcapApp* app);

// ---- capture sessions ----
// Fills `out` with the next unused default session name ("Scan_1", "Scan_2", ...).
void auto_pcap_session_default_name(AutoPcapApp* app, char* out, size_t out_size);
// Begins a session named `name`: sets session_dir = pcaps/<name>, mkdir's it,
// and resets the live capture counter.
void auto_pcap_session_begin(AutoPcapApp* app, const char* name);

// (Re)create the UART from current settings and wire the rx callbacks. Safe to
// call at startup and whenever the ESP UART channel/baud setting changes (must
// NOT be called while the engine or a scan worker is running).
void auto_pcap_uart_apply(AutoPcapApp* app);

// ---- one-shot air scan for the whitelist "scan & pick" flow ----
// Runs a scanap + list -a on a worker thread, fills app->scan_results/scan_count
// (deduped by SSID), then sends AutoPcapCustomEventScanDone to the dispatcher.
void auto_pcap_scan_start(AutoPcapApp* app);
void auto_pcap_scan_stop(AutoPcapApp* app);
