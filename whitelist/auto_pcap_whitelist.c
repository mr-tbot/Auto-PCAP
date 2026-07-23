#include "auto_pcap_whitelist.h"
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

AutoPcapWhitelist* auto_pcap_whitelist_alloc(void) {
    AutoPcapWhitelist* wl = malloc(sizeof(AutoPcapWhitelist));
    memset(wl, 0, sizeof(AutoPcapWhitelist));
    return wl;
}

void auto_pcap_whitelist_free(AutoPcapWhitelist* wl) {
    if(wl) free(wl);
}

int auto_pcap_whitelist_count(const AutoPcapWhitelist* wl) {
    return wl ? wl->count : 0;
}

const char* auto_pcap_whitelist_get(const AutoPcapWhitelist* wl, int index) {
    if(!wl || index < 0 || index >= wl->count) return NULL;
    return wl->entries[index];
}

static bool ci_equal(const char* a, const char* b) {
    while(*a && *b) {
        if(tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
        a++;
        b++;
    }
    return *a == *b;
}

int auto_pcap_whitelist_index_of(const AutoPcapWhitelist* wl, const char* ssid) {
    if(!wl || !ssid) return -1;
    for(int i = 0; i < wl->count; i++) {
        if(ci_equal(wl->entries[i], ssid)) return i;
    }
    return -1;
}

bool auto_pcap_whitelist_add(AutoPcapWhitelist* wl, const char* ssid) {
    if(!wl || !ssid || ssid[0] == '\0') return false;
    if(wl->count >= AUTOPCAP_WHITELIST_MAX) return false;
    for(int i = 0; i < wl->count; i++) {
        if(ci_equal(wl->entries[i], ssid)) return false; // duplicate
    }
    strncpy(wl->entries[wl->count], ssid, AUTOPCAP_WHITELIST_ENTRY_MAX - 1);
    wl->entries[wl->count][AUTOPCAP_WHITELIST_ENTRY_MAX - 1] = '\0';
    wl->count++;
    return true;
}

void auto_pcap_whitelist_remove(AutoPcapWhitelist* wl, int index) {
    if(!wl || index < 0 || index >= wl->count) return;
    for(int i = index; i < wl->count - 1; i++) {
        memcpy(wl->entries[i], wl->entries[i + 1], AUTOPCAP_WHITELIST_ENTRY_MAX);
    }
    wl->count--;
    memset(wl->entries[wl->count], 0, AUTOPCAP_WHITELIST_ENTRY_MAX);
}

void auto_pcap_whitelist_clear(AutoPcapWhitelist* wl) {
    if(!wl) return;
    memset(wl->entries, 0, sizeof(wl->entries));
    wl->count = 0;
}

bool auto_pcap_whitelist_match(const AutoPcapWhitelist* wl, const char* ssid) {
    if(!wl || !ssid) return false;
    for(int i = 0; i < wl->count; i++) {
        const char* pat = wl->entries[i];
        size_t plen = strlen(pat);
        if(plen > 0 && pat[plen - 1] == '*') {
            // prefix match on pat[0..plen-1)
            size_t pref = plen - 1;
            bool ok = true;
            for(size_t k = 0; k < pref; k++) {
                if(ssid[k] == '\0' ||
                   tolower((unsigned char)ssid[k]) != tolower((unsigned char)pat[k])) {
                    ok = false;
                    break;
                }
            }
            if(ok) return true;
        } else {
            if(ci_equal(pat, ssid)) return true;
        }
    }
    return false;
}

static void trim(char* s) {
    // strip trailing CR/LF/space
    size_t n = strlen(s);
    while(n > 0 && (s[n - 1] == '\r' || s[n - 1] == '\n' || s[n - 1] == ' ' || s[n - 1] == '\t')) {
        s[--n] = '\0';
    }
    // strip leading space
    size_t start = 0;
    while(s[start] == ' ' || s[start] == '\t') start++;
    if(start > 0) memmove(s, s + start, strlen(s + start) + 1);
}

bool auto_pcap_whitelist_load(AutoPcapWhitelist* wl, Storage* storage, const char* path) {
    if(!wl || !storage || !path) return false;
    auto_pcap_whitelist_clear(wl);

    File* f = storage_file_alloc(storage);
    if(!storage_file_open(f, path, FSAM_READ, FSOM_OPEN_EXISTING)) {
        storage_file_free(f);
        return false;
    }

    char line[AUTOPCAP_WHITELIST_ENTRY_MAX + 8];
    size_t li = 0;
    char c;
    while(storage_file_read(f, &c, 1) == 1) {
        if(c == '\n' || c == '\r') {
            if(li > 0) {
                line[li] = '\0';
                trim(line);
                if(line[0] != '\0' && line[0] != '#') auto_pcap_whitelist_add(wl, line);
                li = 0;
            }
        } else if(li < sizeof(line) - 1) {
            line[li++] = c;
        }
    }
    if(li > 0) {
        line[li] = '\0';
        trim(line);
        if(line[0] != '\0' && line[0] != '#') auto_pcap_whitelist_add(wl, line);
    }

    storage_file_close(f);
    storage_file_free(f);
    return true;
}

bool auto_pcap_whitelist_save(const AutoPcapWhitelist* wl, Storage* storage, const char* path) {
    if(!wl || !storage || !path) return false;

    File* f = storage_file_alloc(storage);
    if(!storage_file_open(f, path, FSAM_WRITE, FSOM_CREATE_ALWAYS)) {
        storage_file_free(f);
        return false;
    }

    const char* hdr =
        "# Auto-PCAP protected-SSID whitelist. One entry per line.\n"
        "# Exact (case-insensitive) match, or trailing '*' for prefix (e.g. Corp-*).\n"
        "# Matching networks are NEVER deauthed.\n";
    storage_file_write(f, hdr, strlen(hdr));

    for(int i = 0; i < wl->count; i++) {
        storage_file_write(f, wl->entries[i], strlen(wl->entries[i]));
        storage_file_write(f, "\n", 1);
    }

    storage_file_close(f);
    storage_file_free(f);
    return true;
}
