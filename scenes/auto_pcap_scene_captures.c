#include "../auto_pcap_i.h"
#include <string.h>

// Lists capture sessions (subfolders of pcaps/), newest naming first-ish.
// Selecting one opens its file list.

#define CAP_MAX_SESSIONS 64

static char g_sessions[CAP_MAX_SESSIONS][AUTOPCAP_TEXT_INPUT_STORE_SIZE + 1];
static int g_session_count;

static void auto_pcap_captures_cb(void* context, uint32_t index) {
    AutoPcapApp* app = context;
    view_dispatcher_send_custom_event(app->view_dispatcher, index);
}

static int count_pcaps(AutoPcapApp* app, const char* session) {
    char path[200];
    snprintf(path, sizeof(path), "%s/%s", AUTOPCAP_APP_FOLDER_PCAPS, session);
    int count = 0;
    File* dir = storage_file_alloc(app->storage);
    if(storage_dir_open(dir, path)) {
        FileInfo info;
        char name[128];
        while(storage_dir_read(dir, &info, name, sizeof(name))) {
            if(info.flags & FSF_DIRECTORY) continue;
            const char* dot = strrchr(name, '.');
            if(dot && strcmp(dot, ".pcap") == 0) count++;
        }
        storage_dir_close(dir);
    }
    storage_file_free(dir);
    return count;
}

void auto_pcap_scene_captures_on_enter(void* context) {
    AutoPcapApp* app = context;
    Submenu* submenu = app->submenu;
    submenu_reset(submenu);
    submenu_set_header(submenu, "Capture sessions");

    g_session_count = 0;
    File* dir = storage_file_alloc(app->storage);
    if(storage_dir_open(dir, AUTOPCAP_APP_FOLDER_PCAPS)) {
        FileInfo info;
        char name[128];
        while(storage_dir_read(dir, &info, name, sizeof(name)) &&
              g_session_count < CAP_MAX_SESSIONS) {
            if(!(info.flags & FSF_DIRECTORY)) continue;
            strncpy(g_sessions[g_session_count], name, AUTOPCAP_TEXT_INPUT_STORE_SIZE);
            g_sessions[g_session_count][AUTOPCAP_TEXT_INPUT_STORE_SIZE] = '\0';

            char label[160];
            snprintf(label, sizeof(label), "%s (%d)", name, count_pcaps(app, name));
            submenu_add_item(
                submenu, label, (uint32_t)g_session_count, auto_pcap_captures_cb, app);
            g_session_count++;
        }
        storage_dir_close(dir);
    }
    storage_file_free(dir);

    if(g_session_count == 0) {
        submenu_add_item(submenu, "(no captures yet)", 0xFFFF, auto_pcap_captures_cb, app);
    }

    view_dispatcher_switch_to_view(app->view_dispatcher, AutoPcapViewSubmenu);
}

bool auto_pcap_scene_captures_on_event(void* context, SceneManagerEvent event) {
    AutoPcapApp* app = context;
    if(event.type == SceneManagerEventTypeCustom) {
        if(event.event < (uint32_t)g_session_count) {
            strncpy(
                app->selected_capture,
                g_sessions[event.event],
                AUTOPCAP_TEXT_INPUT_STORE_SIZE);
            app->selected_capture[AUTOPCAP_TEXT_INPUT_STORE_SIZE] = '\0';
            scene_manager_next_scene(app->scene_manager, AutoPcapSceneCaptureFiles);
        }
        return true;
    }
    return false;
}

void auto_pcap_scene_captures_on_exit(void* context) {
    AutoPcapApp* app = context;
    submenu_reset(app->submenu);
}
