#include "../auto_pcap_i.h"
#include "auto_pcap_uart.h"
#include <string.h>

// Adapted from the GPLv3 flipperzero-wifi-marauder companion app by 0xchocolate.
// Channel + baud come from app settings so they can match the board wiring and
// the Marauder build (some builds use LPUART pins 15/16 and/or 230400 baud).

struct AutoPcapUart {
    AutoPcapApp* app;
    FuriThread* rx_thread;
    FuriStreamBuffer* rx_stream;
    FuriStreamBuffer* pcap_stream;
    FuriHalSerialHandle* serial_handle;
    volatile bool pcap; // written by the RX IRQ and force_text_mode(); read in IRQ
    uint8_t mark_test_buf[11];
    uint8_t mark_test_idx;
    uint8_t rx_buf[AUTOPCAP_UART_RX_BUF_SIZE + 1];
    void (*handle_rx_data_cb)(uint8_t* buf, size_t len, void* context);
    void (*handle_rx_pcap_cb)(uint8_t* buf, size_t len, void* context);
};

typedef enum {
    WorkerEvtStop = (1 << 0),
    WorkerEvtRxDone = (1 << 1),
    WorkerEvtPcapDone = (1 << 2),
} WorkerEvtFlags;

#define WORKER_ALL_RX_EVENTS (WorkerEvtStop | WorkerEvtRxDone | WorkerEvtPcapDone)

void auto_pcap_uart_set_handle_rx_data_cb(
    AutoPcapUart* uart,
    void (*handle_rx_data_cb)(uint8_t* buf, size_t len, void* context)) {
    furi_assert(uart);
    uart->handle_rx_data_cb = handle_rx_data_cb;
}

void auto_pcap_uart_set_handle_rx_pcap_cb(
    AutoPcapUart* uart,
    void (*handle_rx_pcap_cb)(uint8_t* buf, size_t len, void* context)) {
    furi_assert(uart);
    uart->handle_rx_pcap_cb = handle_rx_pcap_cb;
}

static void auto_pcap_uart_on_irq_cb(
    FuriHalSerialHandle* handle,
    FuriHalSerialRxEvent event,
    void* context) {
    AutoPcapUart* uart = (AutoPcapUart*)context;

    if(event == FuriHalSerialRxEventData) {
        uint8_t data = furi_hal_serial_async_rx(handle);
        const char* mark_begin = "[BUF/BEGIN]";
        const char* mark_close = "[BUF/CLOSE]";
        if(uart->mark_test_idx != 0) {
            // We are trying to match a marker
            if(data == mark_begin[uart->mark_test_idx] ||
               data == mark_close[uart->mark_test_idx]) {
                // Received char matches next char in a marker, append to test buffer
                uart->mark_test_buf[uart->mark_test_idx++] = data;
                if(uart->mark_test_idx == sizeof(uart->mark_test_buf)) {
                    // Test buffer full: decide which marker matched, discard buffer
                    if(!memcmp(
                           uart->mark_test_buf, (void*)mark_begin, sizeof(uart->mark_test_buf))) {
                        uart->pcap = true;
                    } else if(!memcmp(
                                  uart->mark_test_buf,
                                  (void*)mark_close,
                                  sizeof(uart->mark_test_buf))) {
                        uart->pcap = false;
                    }
                    uart->mark_test_idx = 0;
                }
                // Don't pass to stream
                return;
            } else {
                // No longer matches a marker: flush the partial test buffer as data
                if(uart->pcap) {
                    furi_stream_buffer_send(
                        uart->pcap_stream, uart->mark_test_buf, uart->mark_test_idx, 0);
                    furi_thread_flags_set(furi_thread_get_id(uart->rx_thread), WorkerEvtPcapDone);
                } else {
                    furi_stream_buffer_send(
                        uart->rx_stream, uart->mark_test_buf, uart->mark_test_idx, 0);
                    furi_thread_flags_set(furi_thread_get_id(uart->rx_thread), WorkerEvtRxDone);
                }
                uart->mark_test_idx = 0;
            }
        }
        // Buffer empty at this point
        if(data == mark_begin[0]) {
            // Received a possible marker start, begin matching
            uart->mark_test_buf[uart->mark_test_idx++] = data;
        } else {
            // Plain data
            if(uart->pcap) {
                furi_stream_buffer_send(uart->pcap_stream, &data, 1, 0);
                furi_thread_flags_set(furi_thread_get_id(uart->rx_thread), WorkerEvtPcapDone);
            } else {
                furi_stream_buffer_send(uart->rx_stream, &data, 1, 0);
                furi_thread_flags_set(furi_thread_get_id(uart->rx_thread), WorkerEvtRxDone);
            }
        }
    }
}

static int32_t uart_worker(void* context) {
    AutoPcapUart* uart = (void*)context;

    while(1) {
        uint32_t events =
            furi_thread_flags_wait(WORKER_ALL_RX_EVENTS, FuriFlagWaitAny, FuriWaitForever);
        furi_check((events & FuriFlagError) == 0);
        if(events & WorkerEvtStop) break;
        if(events & WorkerEvtRxDone) {
            size_t len = furi_stream_buffer_receive(
                uart->rx_stream, uart->rx_buf, AUTOPCAP_UART_RX_BUF_SIZE, 0);
            if(len > 0) {
                if(uart->handle_rx_data_cb) uart->handle_rx_data_cb(uart->rx_buf, len, uart->app);
            }
        }
        if(events & WorkerEvtPcapDone) {
            size_t len = furi_stream_buffer_receive(
                uart->pcap_stream, uart->rx_buf, AUTOPCAP_UART_RX_BUF_SIZE, 0);
            if(len > 0) {
                if(uart->handle_rx_pcap_cb) uart->handle_rx_pcap_cb(uart->rx_buf, len, uart->app);
            }
        }
    }

    furi_stream_buffer_free(uart->rx_stream);
    furi_stream_buffer_free(uart->pcap_stream);

    return 0;
}

void auto_pcap_uart_tx(AutoPcapUart* uart, uint8_t* data, size_t len) {
    furi_hal_serial_tx(uart->serial_handle, data, len);
}

void auto_pcap_uart_tx_str(AutoPcapUart* uart, const char* str) {
    auto_pcap_uart_tx(uart, (uint8_t*)str, strlen(str));
}

// Force the RX router back to console/text mode. The [BUF/BEGIN]/[BUF/CLOSE]
// pair that toggles uart->pcap is only reset by a clean, contiguous [BUF/CLOSE].
// If a capture is cut off (e.g. "stopscan" mid-frame) that CLOSE never arrives
// and the flag sticks true, silently routing all later scan/list text into the
// pcap stream -> the parser sees nothing (0 APs) and close_pcap never fires (the
// capture counter freezes). The engine calls this at every capture boundary so
// one missed CLOSE can't wedge the whole session.
void auto_pcap_uart_force_text_mode(AutoPcapUart* uart) {
    if(!uart) return;
    uart->pcap = false;
    uart->mark_test_idx = 0;
}

AutoPcapUart* auto_pcap_uart_init(AutoPcapApp* app) {
    AutoPcapUart* uart = malloc(sizeof(AutoPcapUart));

    uart->app = app;
    uart->pcap = false;
    uart->mark_test_idx = 0;
    uart->handle_rx_data_cb = NULL;
    uart->handle_rx_pcap_cb = NULL;
    uart->rx_stream = furi_stream_buffer_alloc(AUTOPCAP_UART_RX_BUF_SIZE, 1);
    uart->pcap_stream = furi_stream_buffer_alloc(AUTOPCAP_UART_RX_BUF_SIZE, 1);
    uart->rx_thread = furi_thread_alloc();
    furi_thread_set_name(uart->rx_thread, "AutoPcapUartRxThread");
    // Callbacks append to FuriStrings + write pcap; give the worker room.
    furi_thread_set_stack_size(uart->rx_thread, 2048);
    furi_thread_set_context(uart->rx_thread, uart);
    furi_thread_set_callback(uart->rx_thread, uart_worker);
    furi_thread_start(uart->rx_thread);

    FuriHalSerialId channel =
        (app->settings.uart_channel == 1) ? FuriHalSerialIdLpuart : FuriHalSerialIdUsart;
    uint32_t baud = app->settings.uart_baud ? app->settings.uart_baud : 115200;

    uart->serial_handle = furi_hal_serial_control_acquire(channel);
    furi_check(uart->serial_handle);
    furi_hal_serial_init(uart->serial_handle, baud);
    furi_hal_serial_async_rx_start(
        uart->serial_handle, auto_pcap_uart_on_irq_cb, uart, false);

    return uart;
}

void auto_pcap_uart_free(AutoPcapUart* uart) {
    furi_assert(uart);

    // Tear down the serial the same way the working companions do: stop the
    // async RX before deinit/release, otherwise a later re-acquire comes back in
    // a state where TX no longer reaches the pin.
    furi_hal_serial_async_rx_stop(uart->serial_handle);
    furi_hal_serial_deinit(uart->serial_handle);
    furi_hal_serial_control_release(uart->serial_handle);

    furi_thread_flags_set(furi_thread_get_id(uart->rx_thread), WorkerEvtStop);
    furi_thread_join(uart->rx_thread);
    furi_thread_free(uart->rx_thread);

    free(uart);
}
