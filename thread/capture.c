#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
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
static const char *TAG = "CAP_UART";
#define MAX_MAC 125
#define QUEUE_BYTES (48 * 1024)
enum { RX=0, TX_REQUEST=1, TX_OK=2, TX_FAIL=3, RX_ACK=4, STATS=5, TX_REJECT=6 };
// Wire fields little endian; CRC16 follows the variable length payload.
typedef struct __attribute__((packed)) {
    uint8_t sync[2]; uint16_t len;
    uint8_t event, channel; int8_t rssi; uint8_t lqi;
    uint16_t error; uint32_t seq, dropped;
    uint64_t esp_us, radio_us; uint32_t capture_us;
    uint8_t mac[MAX_MAC];
} record_t;
_Static_assert(offsetof(record_t,mac)==38,"wire header mismatch");
#define SLOTS (QUEUE_BYTES / sizeof(record_t))
static DRAM_ATTR record_t queue[SLOTS];
static DRAM_ATTR portMUX_TYPE mux=portMUX_INITIALIZER_UNLOCKED;
static DRAM_ATTR unsigned head, tail, used;
static DRAM_ATTR uint32_t seq, dropped;
static DRAM_ATTR bool ready;

// All frame data copied before publication; no UART/logging in ISR.
// Measures entry through copy/metadata/slot reservation, excluding final publish/unlock.
static void IRAM_ATTR capture_frame(const uint8_t *frame, uint8_t event,
    uint8_t channel, const esp_ieee802154_frame_info_t *info, uint16_t error, bool isr)
{
    if (!CAPTURE_ENABLED || !ready || !frame || frame[0]<=2 || frame[0]>127) return;
    int64_t start=esp_timer_get_time();
    if (isr) {
        portENTER_CRITICAL_ISR(&mux);
    } else {
        portENTER_CRITICAL(&mux);
    }
    uint32_t id=++seq;
    if(used==SLOTS) { ++dropped; }
    else {
        record_t *r=&queue[tail];
        r->sync[0]=0xa5; r->sync[1]=0x5a; r->len=frame[0]-2;
        r->event=event; r->channel=channel; r->rssi=info?info->rssi:127;
        r->lqi=info?info->lqi:0; r->error=error; r->seq=id; r->dropped=dropped;
        r->esp_us=start; r->radio_us=info?info->timestamp:0;
        for(unsigned i=0;i<r->len;i++) r->mac[i]=frame[i+1];
        r->capture_us=(uint32_t)(esp_timer_get_time()-start);
        if(++tail==SLOTS) tail=0;
        ++used;
    }
    if (isr) {
        portEXIT_CRITICAL_ISR(&mux);
    } else {
        portEXIT_CRITICAL(&mux);
    }
}
extern esp_err_t __real_esp_ieee802154_transmit(const uint8_t *, bool);
extern esp_err_t __real_esp_ieee802154_transmit_at(const uint8_t *, bool, uint32_t);
extern void __real_esp_ieee802154_receive_done(uint8_t *, esp_ieee802154_frame_info_t *);
extern void __real_esp_ieee802154_transmit_done(const uint8_t *, const uint8_t *, esp_ieee802154_frame_info_t *);
extern void __real_esp_ieee802154_transmit_failed(const uint8_t *, esp_ieee802154_tx_error_t);

esp_err_t __wrap_esp_ieee802154_transmit(const uint8_t *frame, bool cca)
{
    uint8_t ch=esp_ieee802154_get_channel();
    capture_frame(frame,TX_REQUEST,ch,NULL,0,false);
    esp_err_t err=__real_esp_ieee802154_transmit(frame,cca);
    if(err!=ESP_OK) capture_frame(frame,TX_REJECT,ch,NULL,(uint16_t)err,false);
    return err;
}
esp_err_t __wrap_esp_ieee802154_transmit_at(const uint8_t *frame,bool cca,uint32_t time)
{
    uint8_t ch=esp_ieee802154_get_channel();
    capture_frame(frame,TX_REQUEST,ch,NULL,0,false);
    esp_err_t err=__real_esp_ieee802154_transmit_at(frame,cca,time);
    if(err!=ESP_OK) capture_frame(frame,TX_REJECT,ch,NULL,(uint16_t)err,false);
    return err;
}
void IRAM_ATTR __wrap_esp_ieee802154_receive_done(uint8_t *frame,esp_ieee802154_frame_info_t *info)
{
    capture_frame(frame,RX,info?info->channel:0,info,0,true);
    __real_esp_ieee802154_receive_done(frame,info);
}
void IRAM_ATTR __wrap_esp_ieee802154_transmit_done(const uint8_t *frame,const uint8_t *ack,esp_ieee802154_frame_info_t *info)
{
    capture_frame(frame,TX_OK,0,NULL,0,true);
    if(ack) capture_frame(ack,RX_ACK,info?info->channel:0,info,0,true);
    __real_esp_ieee802154_transmit_done(frame,ack,info);
}
void IRAM_ATTR __wrap_esp_ieee802154_transmit_failed(const uint8_t *frame,esp_ieee802154_tx_error_t error)
{
    capture_frame(frame,TX_FAIL,0,NULL,(uint16_t)error,true);
    __real_esp_ieee802154_transmit_failed(frame,error);
}
static uint16_t crc16(const uint8_t *p,size_t n)
{
    uint16_t c=0xffff;
    while(n--) { c^=(uint16_t)*p++<<8; for(int i=0;i<8;i++) c=(c&0x8000)?(c<<1)^0x1021:c<<1; }
    return c;
}
static void send_record(record_t *r)
{
    uint8_t packet[sizeof(record_t)+2];
    size_t n=offsetof(record_t,mac)+r->len;
    for(size_t i=0;i<n;i++) packet[i]=((uint8_t*)r)[i];
    uint16_t c=crc16(packet,n); packet[n]=c&255; packet[n+1]=c>>8;
    int written = uart_write_bytes(CAP_UART, packet, n + 2);
    if (written != (int)(n + 2)) {
        ESP_LOGE(TAG, "UART write: %d / %u bytes", written, (unsigned)(n + 2));
    }
}
static void serial_task(void *arg)
{
    (void)arg;
    int64_t last=0;
    for(;;) {
        record_t r; bool have=false;
        portENTER_CRITICAL(&mux);
        if(used) { r=queue[head]; if(++head==SLOTS) head=0; --used; have=true; }
        else if(esp_timer_get_time()-last>=1000000) {
            r=(record_t){.sync={0xa5,0x5a},.event=STATS,.seq=seq,.dropped=dropped,.esp_us=esp_timer_get_time(),.rssi=127};
            last=r.esp_us; have=true;
        }
        portEXIT_CRITICAL(&mux);
        if(have) send_record(&r); else vTaskDelay(1);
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
