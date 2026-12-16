#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/uart.h"
#include "esp_attr.h"
#include "esp_err.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_ieee802154.h"
#include "capture.h"

#ifndef CAPTURE_ENABLED
#define CAPTURE_ENABLED 1
#endif
#define CAP_UART UART_NUM_0
#define CAP_BAUD 921600
#define CAP_TX_GPIO 16
#define CAP_RX_GPIO 17
#define MAX_PSDU 127
#define MAX_MAC 125
#define QUEUE_BYTES (48 * 1024)
#define TIME_PENDING UINT32_MAX
static const char *TAG = "CAP_UART";
enum { RX=0, TX_REQUEST=1, STATS=5 };

// Native aligned storage, not the UART wire format.
// Keep the original length prefix and MAC bytes (without FCS); no parsing.
// Snapshot only information whose lifetime may end at the driver callback.
typedef struct {
    uint64_t esp_us, radio_us;
    uint32_t seq, dropped, hook_us;
    uint8_t event, channel;
    int8_t rssi;
    uint8_t lqi;
    uint8_t raw[1 + MAX_PSDU];
} capture_slot_t;
#define SLOTS (QUEUE_BYTES / sizeof(capture_slot_t))
_Static_assert(SLOTS > 0, "queue too small");
_Static_assert(offsetof(capture_slot_t, hook_us) % 4 == 0, "unaligned timing");
_Static_assert(__atomic_always_lock_free(sizeof(uint32_t), 0), "timing atomics must be lock-free");
static DRAM_ATTR capture_slot_t queue[SLOTS];
static DRAM_ATTR portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED;
static DRAM_ATTR unsigned head, tail, used;
static DRAM_ATTR uint32_t seq, dropped;
static DRAM_ATTR bool ready;

// UART format unchanged from V2.3/V2.5 (little endian).
typedef struct __attribute__((packed)) {
    uint8_t sync[2]; uint16_t len;
    uint8_t event, channel; int8_t rssi; uint8_t lqi;
    uint16_t error; uint32_t seq, dropped;
    uint64_t esp_us, radio_us; uint32_t capture_us;
    uint8_t mac[MAX_MAC];
} record_t;
_Static_assert(offsetof(record_t, mac) == 38, "wire header mismatch");

// V2.7: reserve, copy, snapshot and publish only. No UART, CRC or formatting.
// The consumer may not reclaim a pending slot until finish_capture completes.
static capture_slot_t * IRAM_ATTR __attribute__((noinline)) capture_frame(
    const uint8_t *frame, uint8_t event, uint8_t channel,
    const esp_ieee802154_frame_info_t *info, bool isr, int64_t start)
{
    if (!CAPTURE_ENABLED || !ready || !frame) return NULL;
    uint8_t len = frame[0];
    if (len <= 2 || len > MAX_PSDU) return NULL;

    if (isr) {
        portENTER_CRITICAL_ISR(&mux);
    } else {
        portENTER_CRITICAL(&mux);
    }
    capture_slot_t *s = NULL;
    uint32_t id = ++seq;
    if (used == SLOTS) {
        ++dropped;
    } else {
        s = &queue[tail];
        __atomic_store_n(&s->hook_us, TIME_PENDING, __ATOMIC_RELAXED);
        // Copy prefix + MAC bytes, excluding the two FCS positions.
        // TX FCS may not yet exist as actual bytes; never read those positions.
        memcpy(s->raw, frame, (size_t)len - 1);
        s->event = event;
        s->channel = channel;
        s->rssi = info ? info->rssi : 127;
        s->lqi = info ? info->lqi : 0;
        s->radio_us = info ? info->timestamp : 0;
        s->esp_us = (uint64_t)start;
        s->seq = id;
        s->dropped = dropped;
        if (++tail == SLOTS) tail = 0;
        ++used;
    }
    if (isr) {
        portEXIT_CRITICAL_ISR(&mux);
    } else {
        portEXIT_CRITICAL(&mux);
    }
    return s;
}

// Timing ends after capture_frame returns, before this final publication.
// Aligned 32-bit release/acquire prevents reading unfinished/recycled records.
static inline __attribute__((always_inline)) void finish_capture(
    capture_slot_t *s, int64_t start, int64_t end)
{
    if (s) {
        uint64_t elapsed = (uint64_t)(end - start);
        uint32_t us = elapsed >= TIME_PENDING ? TIME_PENDING - 1u : (uint32_t)elapsed;
        __atomic_store_n(&s->hook_us, us, __ATOMIC_RELEASE);
    }
}

extern esp_err_t __real_esp_ieee802154_transmit(const uint8_t *, bool);
extern esp_err_t __real_esp_ieee802154_transmit_at(const uint8_t *, bool, uint32_t);
extern void __real_esp_ieee802154_receive_done(uint8_t *, esp_ieee802154_frame_info_t *);
extern void __real_esp_ieee802154_transmit_done(const uint8_t *, const uint8_t *, esp_ieee802154_frame_info_t *);
extern void __real_esp_ieee802154_transmit_failed(const uint8_t *, esp_ieee802154_tx_error_t);

esp_err_t __wrap_esp_ieee802154_transmit(const uint8_t *frame, bool cca)
{
    if (CAPTURE_ENABLED) {
        int64_t t0 = esp_timer_get_time();
        uint8_t ch = esp_ieee802154_get_channel();
        capture_slot_t *s = capture_frame(frame, TX_REQUEST, ch, NULL, false, t0);
        int64_t t1 = esp_timer_get_time();
        finish_capture(s, t0, t1);
    }
    return __real_esp_ieee802154_transmit(frame, cca);
}
esp_err_t __wrap_esp_ieee802154_transmit_at(const uint8_t *frame, bool cca, uint32_t time)
{
    if (CAPTURE_ENABLED) {
        int64_t t0 = esp_timer_get_time();
        uint8_t ch = esp_ieee802154_get_channel();
        capture_slot_t *s = capture_frame(frame, TX_REQUEST, ch, NULL, false, t0);
        int64_t t1 = esp_timer_get_time();
        finish_capture(s, t0, t1);
    }
    return __real_esp_ieee802154_transmit_at(frame, cca, time);
}
void IRAM_ATTR __wrap_esp_ieee802154_receive_done(uint8_t *frame, esp_ieee802154_frame_info_t *info)
{
    if (CAPTURE_ENABLED) {
        int64_t t0 = esp_timer_get_time();
        capture_slot_t *s = capture_frame(frame, RX, info ? info->channel : 0, info, true, t0);
        int64_t t1 = esp_timer_get_time();
        finish_capture(s, t0, t1);
    }
    __real_esp_ieee802154_receive_done(frame, info);
}
// Completion callbacks are pass-through: no duplicate TX, ACK or status capture.
void IRAM_ATTR __wrap_esp_ieee802154_transmit_done(const uint8_t *frame, const uint8_t *ack, esp_ieee802154_frame_info_t *info)
{
    __real_esp_ieee802154_transmit_done(frame, ack, info);
}
void IRAM_ATTR __wrap_esp_ieee802154_transmit_failed(const uint8_t *frame, esp_ieee802154_tx_error_t error)
{
    __real_esp_ieee802154_transmit_failed(frame, error);
}

static uint16_t crc16(const uint8_t *p, size_t n)
{
    uint16_t c = 0xffff;
    while (n--) {
        c ^= (uint16_t)*p++ << 8;
        for (int i = 0; i < 8; i++) c = (c & 0x8000) ? (c << 1) ^ 0x1021 : c << 1;
    }
    return c;
}
static void send_record(const record_t *r)
{
    uint8_t packet[sizeof(record_t) + 2];
    size_t n = offsetof(record_t, mac) + r->len;
    memcpy(packet, r, n);
    uint16_t c = crc16(packet, n);
    packet[n] = c & 255;
    packet[n + 1] = c >> 8;
    int written = uart_write_bytes(CAP_UART, packet, n + 2);
    if (written != (int)(n + 2)) {
        ESP_LOGE(TAG, "UART write: %d / %u bytes", written, (unsigned)(n + 2));
    }
}

// Single consumer. Keep the head slot reserved while processing it outside
// the lock, then release it before UART I/O. Producers never overwrite used slots.
static void serial_task(void *arg)
{
    (void)arg;
    int64_t last = 0;
    for (;;) {
        capture_slot_t *s = NULL;
        uint32_t duration = TIME_PENDING;
        bool stats = false;
        uint32_t stats_seq = 0, stats_dropped = 0;
        int64_t now = esp_timer_get_time();
        portENTER_CRITICAL(&mux);
        if (used) {
            duration = __atomic_load_n(&queue[head].hook_us, __ATOMIC_ACQUIRE);
            if (duration != TIME_PENDING) s = &queue[head];
        } else if (now - last >= 1000000) {
            stats = true;
            stats_seq = seq;
            stats_dropped = dropped;
            last = now;
        }
        portEXIT_CRITICAL(&mux);

        if (s) {
            record_t r = {
                .sync = {0xa5, 0x5a},
                .len = s->raw[0] - 2,
                .event = s->event, .channel = s->channel,
                .rssi = s->rssi, .lqi = s->lqi,
                .seq = s->seq, .dropped = s->dropped,
                .esp_us = s->esp_us, .radio_us = s->radio_us,
                .capture_us = duration
            };
            memcpy(r.mac, s->raw + 1, r.len);
            portENTER_CRITICAL(&mux);
            if (++head == SLOTS) head = 0;
            --used;
            portEXIT_CRITICAL(&mux);
            send_record(&r);
        } else if (stats) {
            record_t r = {
                .sync = {0xa5, 0x5a}, .event = STATS, .rssi = 127,
                .seq = stats_seq, .dropped = stats_dropped, .esp_us = (uint64_t)now
            };
            send_record(&r);
        } else {
            // Do not spin or block the producer when a record is pending.
            vTaskDelay(1);
        }
    }
}
void capture_init(void)
{
    if (!CAPTURE_ENABLED) {
        ESP_LOGW(TAG, "Capture disabled at build time");
        return;
    }
    uart_config_t cfg = {
        .baud_rate = CAP_BAUD,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT
    };
    ESP_ERROR_CHECK(uart_param_config(CAP_UART, &cfg));
    ESP_ERROR_CHECK(uart_set_pin(CAP_UART, CAP_TX_GPIO, CAP_RX_GPIO,
                                 UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE));
    ESP_ERROR_CHECK(uart_driver_install(CAP_UART, 2048, 8192, 0, NULL, 0));
    uint32_t actual_baud = 0;
    ESP_ERROR_CHECK(uart_get_baudrate(CAP_UART, &actual_baud));
    const char marker[] = "UART_CAPTURE_READY\r\n";
    int written = uart_write_bytes(CAP_UART, marker, sizeof(marker) - 1);
    ESP_ERROR_CHECK(written == (int)(sizeof(marker) - 1) ? ESP_OK : ESP_FAIL);
    ESP_ERROR_CHECK(uart_wait_tx_done(CAP_UART, pdMS_TO_TICKS(1000)));
    ESP_LOGI(TAG, "UART0 TX=%d RX=%d baud=%lu; starting serial task",
             CAP_TX_GPIO, CAP_RX_GPIO, (unsigned long)actual_baud);
    ESP_ERROR_CHECK(xTaskCreate(serial_task, "cap_uart", 4096, NULL, 1, NULL)
                    == pdPASS ? ESP_OK : ESP_ERR_NO_MEM);
    ready = true;
}
