#include "../auto_pcap_i.h"
#include <string.h>
#include <input/input.h>

// Read-only list of the .pcap files in a chosen session, with sizes, plus a
// Delete action (removes the whole session folder).

#define CAPFILES_EVENT_DELETE 0xDE1E7E

static void auto_pcap_capfiles_button_cb(GuiButtonType result, InputType type, void* context) {
    AutoPcapApp* app = context;
    if(type == InputTypeShort && result == GuiButtonTypeRight) {
        view_dispatcher_send_custom_event(app->view_dispatcher, CAPFILES_EVENT_DELETE);
    }
}

void auto_pcap_scene_capture_files_on_enter(void* context) {
    AutoPcapApp* app = context;
    Widget* widget = app->widget;
    widget_reset(widget);

    char path[200];
    snprintf(path, sizeof(path), "%s/%s", AUTOPCAP_APP_FOLDER_PCAPS, app->selected_capture);

    FuriString* text = furi_string_alloc();
    furi_string_printf(text, "%s\n\n", app->selected_capture);

    int count = 0;
    uint64_t total = 0;
    File* dir = storage_file_alloc(app->storage);
    if(storage_dir_open(dir, path)) {
        FileInfo info;
        char name[128];
        while(storage_dir_read(dir, &info, name, sizeof(name))) {
            if(info.flags & FSF_DIRECTORY) continue;
            const char* dot = strrchr(name, '.');
            if(!dot || strcmp(dot, ".pcap") != 0) continue;
            count++;
            total += info.size;
            furi_string_cat_printf(text, "%s\n  %lu B\n", name, (unsigned long)info.size);
        }
        storage_dir_close(dir);
    }
    storage_file_free(dir);

    if(count == 0) {
        furi_string_cat_str(text, "(no pcap files)\n");
    } else {
        furi_string_cat_printf(text, "\n%d files, %lu B total\n", count, (unsigned long)total);
    }
    furi_string_cat_str(text, "\nCopy off SD:\napps_data/auto_pcap/pcaps/");

    widget_add_text_scroll_element(widget, 0, 0, 128, 52, furi_string_get_cstr(text));
    widget_add_button_element(
        widget, GuiButtonTypeRight, "Delete", auto_pcap_capfiles_button_cb, app);
    furi_string_free(text);

    view_dispatcher_switch_to_view(app->view_dispatcher, AutoPcapViewWidget);
}

bool auto_pcap_scene_capture_files_on_event(void* context, SceneManagerEvent event) {
    AutoPcapApp* app = context;
    if(event.type == SceneManagerEventTypeCustom && event.event == CAPFILES_EVENT_DELETE) {
        DialogMessage* msg = dialog_message_alloc();
        dialog_message_set_header(msg, "Delete session?", 64, 4, AlignCenter, AlignTop);
        dialog_message_set_text(
            msg, app->selected_capture, 64, 30, AlignCenter, AlignCenter);
        dialog_message_set_buttons(msg, "Cancel", NULL, "Delete");
        DialogMessageButton res = dialog_message_show(app->dialogs, msg);
        dialog_message_free(msg);

        if(res == DialogMessageButtonRight) {
            char path[200];
            snprintf(
                path, sizeof(path), "%s/%s", AUTOPCAP_APP_FOLDER_PCAPS, app->selected_capture);
            storage_simply_remove_recursive(app->storage, path);
            scene_manager_previous_scene(app->scene_manager); // back to session list
        }
        return true;
    }
    return false;
}

void auto_pcap_scene_capture_files_on_exit(void* context) {
    AutoPcapApp* app = context;
    widget_reset(app->widget);
}
