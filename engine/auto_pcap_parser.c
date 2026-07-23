#include "auto_pcap_parser.h"
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

// Parse "[<index>][CH:<channel>] <essid> <rssi>[ (selected)]"
bool auto_pcap_parse_ap_line(const char* line, AutoPcapApRecord* rec) {
    if(!line || !rec) return false;

    // Must start with '['
    const char* p = line;
    while(*p == ' ' || *p == '\t') p++;
    if(*p != '[') return false;
    p++;

    // index digits
    if(!isdigit((unsigned char)*p)) return false;
    int index = 0;
    while(isdigit((unsigned char)*p)) {
        index = index * 10 + (*p - '0');
        p++;
    }
    if(*p != ']') return false;
    p++;

    // "[CH:"
    if(strncmp(p, "[CH:", 4) != 0) return false;
    p += 4;
    if(!isdigit((unsigned char)*p) && *p != '-') return false;
    int chan = atoi(p);
    if(*p == '-') p++;
    while(isdigit((unsigned char)*p)) p++;
    if(*p != ']') return false;
    p++;

    // single space then essid
    if(*p == ' ') p++;

    // Copy remainder into a local buffer for tokenizing
    char rest[160];
    strncpy(rest, p, sizeof(rest) - 1);
    rest[sizeof(rest) - 1] = '\0';

    // Strip trailing CR/LF/space
    size_t n = strlen(rest);
    while(n > 0 && (rest[n - 1] == '\r' || rest[n - 1] == '\n' || rest[n - 1] == ' ')) {
        rest[--n] = '\0';
    }

    // Strip optional " (selected)" suffix
    bool selected = false;
    const char* sel = " (selected)";
    size_t sellen = strlen(sel);
    if(n >= sellen && strcmp(rest + n - sellen, sel) == 0) {
        selected = true;
        n -= sellen;
        rest[n] = '\0';
        while(n > 0 && rest[n - 1] == ' ') rest[--n] = '\0';
    }

    // rssi = last whitespace-delimited token; it must be a (possibly negative) number
    int last_sp = -1;
    for(int i = (int)n - 1; i >= 0; i--) {
        if(rest[i] == ' ') {
            last_sp = i;
            break;
        }
    }

    int rssi = 0;
    if(last_sp >= 0) {
        const char* tok = rest + last_sp + 1;
        // validate numeric
        const char* t = tok;
        if(*t == '-') t++;
        bool numeric = (*t != '\0');
        for(const char* q = t; *q; q++) {
            if(!isdigit((unsigned char)*q)) {
                numeric = false;
                break;
            }
        }
        if(numeric) {
            rssi = atoi(tok);
            rest[last_sp] = '\0'; // essid = everything before the rssi token
        }
        // if not numeric, essid keeps the whole remainder, rssi stays 0
    }

    // essid = rest (trim trailing spaces again)
    size_t e = strlen(rest);
    while(e > 0 && rest[e - 1] == ' ') rest[--e] = '\0';

    rec->index = index;
    rec->channel = chan;
    rec->rssi = rssi;
    rec->selected = selected;
    strncpy(rec->ssid, rest, AUTOPCAP_AP_SSID_MAX - 1);
    rec->ssid[AUTOPCAP_AP_SSID_MAX - 1] = '\0';
    return true;
}

int auto_pcap_parse_ap_list(const char* text, AutoPcapApRecord* out, int max) {
    if(!text || !out || max <= 0) return 0;

    int count = 0;
    const char* p = text;
    char line[192];

    while(*p && count < max) {
        // read one line
        size_t li = 0;
        while(*p && *p != '\n') {
            if(li < sizeof(line) - 1) line[li++] = *p;
            p++;
        }
        line[li] = '\0';
        if(*p == '\n') p++;

        AutoPcapApRecord rec;
        if(auto_pcap_parse_ap_line(line, &rec)) {
            out[count++] = rec;
        }
    }
    return count;
}
