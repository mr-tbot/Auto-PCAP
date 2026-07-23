#pragma once

// UART bridge to an ESP32 running Marauder firmware.
//
// Adapted from the GPLv3 flipperzero-wifi-marauder companion app by 0xchocolate.
// The single-serial protocol frames PCAP bytes between the ASCII markers
// "[BUF/BEGIN]" and "[BUF/CLOSE]"; everything outside those markers is console
// text. Requires Marauder FW >= v0.13.7 (unified serial) for PCAP-over-serial.

#include <furi_hal.h>

#define AUTOPCAP_UART_RX_BUF_SIZE (2048)

#ifndef AUTOPCAP_DEAUTH_APP_FWD
#define AUTOPCAP_DEAUTH_APP_FWD
typedef struct AutoPcapApp AutoPcapApp;
#endif
typedef struct AutoPcapUart AutoPcapUart;

void auto_pcap_uart_set_handle_rx_data_cb(
    AutoPcapUart* uart,
    void (*handle_rx_data_cb)(uint8_t* buf, size_t len, void* context));
void auto_pcap_uart_set_handle_rx_pcap_cb(
    AutoPcapUart* uart,
    void (*handle_rx_pcap_cb)(uint8_t* buf, size_t len, void* context));

void auto_pcap_uart_tx(AutoPcapUart* uart, uint8_t* data, size_t len);

// Convenience: transmit a null-terminated command string as-is.
void auto_pcap_uart_tx_str(AutoPcapUart* uart, const char* str);

// Force the RX router back to console/text mode (undo a stuck pcap-stream
// routing left by a capture that never received its [BUF/CLOSE] marker).
void auto_pcap_uart_force_text_mode(AutoPcapUart* uart);

AutoPcapUart* auto_pcap_uart_init(AutoPcapApp* app);
void auto_pcap_uart_free(AutoPcapUart* uart);
