#pragma once

#include <gui/view.h>
#include <stdint.h>

// Attack screen: scrolling-ish log tail on the left, a big live capture counter
// on the right that counts up from 0.

typedef struct AutoPcapAttackView AutoPcapAttackView;

AutoPcapAttackView* auto_pcap_attack_view_alloc(void);
void auto_pcap_attack_view_free(AutoPcapAttackView* v);
View* auto_pcap_attack_view_get_view(AutoPcapAttackView* v);

// Reset the counter to 0 and clear the log (call when a session starts).
void auto_pcap_attack_view_reset(AutoPcapAttackView* v);

// Push the latest log tail + capture count (call from the GUI tick).
void auto_pcap_attack_view_update(AutoPcapAttackView* v, const char* log_tail, uint32_t captures);
