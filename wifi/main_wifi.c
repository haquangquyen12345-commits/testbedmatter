#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/ringbuf.h"
#include "driver/uart.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "nvs_flash.h"
#include "esp_netif.h"
#include "lwip/sockets.h"

#define WIFI_SSID "quyendeptraivl"
#define WIFI_PASS "cccccccc"

#define UDP_TEST_PORT 8080
#define MAX_FRAME 2000
#define DATA_RING_SIZE (24 * 1024)
#define META_RING_SIZE (4 * 1024)

#define PCAP_UART_NUM UART_NUM_0
#define PCAP_BAUD_RATE 921600
#define UART_TASK_PRIO (tskIDLE_PRIORITY + 1) // Ưu tiên thấp nhất: chỉ đẩy UART khi CPU rảnh

typedef struct __attribute__((packed))
{
    int64_t t0_us;
    uint32_t capture_us;
} meta_t;

static RingbufHandle_t data_ring = NULL;
static RingbufHandle_t meta_ring = NULL;
static uint32_t s_gw_ip = 0;

// 1. HÀM CAPTURE TRỌN VẸN: Gồm cả cấp phát, copy và chốt dữ liệu trong Ringbuffer
static __attribute__((noinline)) BaseType_t capture(const void *buf, size_t len)
{
    if (buf == NULL || len < 14 || len > MAX_FRAME || data_ring == NULL)
        return pdFALSE;

    return xRingbufferSend(data_ring, buf, len, 0);
}

// 2. MACRO ĐO BÊN NGOÀI: Đo trọn từ trước khi gọi capture() đến khi capture() trả về
#define CALL_AND_MEASURE_CAPTURE(buf, len)                  \
    do                                                      \
    {                                                       \
        int64_t _t0 = esp_timer_get_time();                 \
        BaseType_t _ok = capture((buf), (len));             \
        int64_t _t1 = esp_timer_get_time();                 \
        if (_ok == pdTRUE && meta_ring != NULL)             \
        {                                                   \
            meta_t _m = {_t0, (uint32_t)(_t1 - _t0)};       \
            xRingbufferSend(meta_ring, &_m, sizeof(_m), 0); \
        }                                                   \
    } while (0)

// --- CÁC HÀM HOOK LWIP / WI-FI ---
extern esp_err_t __real_esp_netif_receive(esp_netif_t *n, void *buffer, size_t len, void *eb);
esp_err_t __wrap_esp_netif_receive(esp_netif_t *n, void *buffer, size_t len, void *eb)
{
    CALL_AND_MEASURE_CAPTURE(buffer, len);
    return __real_esp_netif_receive(n, buffer, len, eb);
}

extern esp_err_t __real_esp_wifi_internal_tx(wifi_interface_t ifx, void *buffer, uint16_t len);
esp_err_t __wrap_esp_wifi_internal_tx(wifi_interface_t ifx, void *buffer, uint16_t len)
{
    CALL_AND_MEASURE_CAPTURE(buffer, len);
    return __real_esp_wifi_internal_tx(ifx, buffer, len);
}

extern esp_err_t __real_esp_wifi_internal_tx_by_ref(wifi_interface_t ifx, void *buffer, size_t len, void *netstack_buf);
esp_err_t __wrap_esp_wifi_internal_tx_by_ref(wifi_interface_t ifx, void *buffer, size_t len, void *netstack_buf)
{
    CALL_AND_MEASURE_CAPTURE(buffer, len);
    return __real_esp_wifi_internal_tx_by_ref(ifx, buffer, len, netstack_buf);
}

// 3. TASK NỀN ƯU TIÊN THẤP NHẤT: Đẩy khung [0xA5 0x5A | len | t0_us | capture_us | raw_data] ra UART
static void uart_tx_task(void *pv)
{
    while (1)
    {
        size_t meta_size = 0;
        meta_t *meta = (meta_t *)xRingbufferReceive(meta_ring, &meta_size, portMAX_DELAY);
        if (meta == NULL)
            continue;

        size_t frame_size = 0;
        void *frame = xRingbufferReceive(data_ring, &frame_size, pdMS_TO_TICKS(10));
        if (frame != NULL)
        {
            uint16_t frame_len = (uint16_t)frame_size;
            uint8_t sync_hdr[4] = {
                0xA5, 0x5A,
                (uint8_t)(frame_len & 0xFF),
                (uint8_t)((frame_len >> 8) & 0xFF)};

            uart_write_bytes(PCAP_UART_NUM, (const char *)sync_hdr, sizeof(sync_hdr));
            uart_write_bytes(PCAP_UART_NUM, (const char *)meta, sizeof(meta_t));
            uart_write_bytes(PCAP_UART_NUM, (const char *)frame, frame_size);

            vRingbufferReturnItem(data_ring, frame);
        }

        vRingbufferReturnItem(meta_ring, meta);
    }
}

// 4. TASK PHÁT TẢI UDP CHIỀU TX (ESP32 -> PC): 7 kích thước x 50 gói
static void udp_tx_test_task(void *pv)
{
    vTaskDelay(pdMS_TO_TICKS(3000)); // Chờ 3s để Python & Wireshark khởi động xong

    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
    if (sock < 0)
    {
        vTaskDelete(NULL);
        return;
    }

    struct sockaddr_in dest_addr = {
        .sin_family = AF_INET,
        .sin_port = htons(UDP_TEST_PORT),
        .sin_addr.s_addr = s_gw_ip};

    const int test_sizes[] = {32, 64, 128, 256, 512, 1024, 1400};
    const size_t num_sizes = sizeof(test_sizes) / sizeof(test_sizes[0]);

    uint8_t *tx_buf = malloc(1400);
    if (tx_buf != NULL)
    {
        memset(tx_buf, 0xAA, 1400);
        for (size_t s = 0; s < num_sizes; s++)
        {
            for (int i = 0; i < 50; i++)
            {
                sendto(sock, tx_buf, test_sizes[s], 0, (struct sockaddr *)&dest_addr, sizeof(dest_addr));
                vTaskDelay(pdMS_TO_TICKS(20));
            }
            vTaskDelay(pdMS_TO_TICKS(300));
        }
        free(tx_buf);
    }

    close(sock);
    vTaskDelete(NULL);
}

static void event_handler(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == WIFI_EVENT && (id == WIFI_EVENT_STA_START || id == WIFI_EVENT_STA_DISCONNECTED))
    {
        esp_wifi_connect();
    }
    else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP)
    {
        ip_event_got_ip_t *event = (ip_event_got_ip_t *)data;
        s_gw_ip = event->ip_info.gw.addr;
        esp_wifi_set_ps(WIFI_PS_NONE);
        xTaskCreate(udp_tx_test_task, "udp_tx_test", 4096, NULL, 5, NULL);
    }
}

void app_main(void)
{
    esp_log_level_set("*", ESP_LOG_NONE);

    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND)
    {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &event_handler, NULL, NULL));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &event_handler, NULL, NULL));

    wifi_config_t wc = {
        .sta = {
            .ssid = WIFI_SSID,
            .password = WIFI_PASS,
            .threshold.authmode = WIFI_AUTH_WPA2_PSK,
        },
    };
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wc));
    ESP_ERROR_CHECK(esp_wifi_start());

    uart_config_t uart_config = {
        .baud_rate = PCAP_BAUD_RATE,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE};
    uart_param_config(PCAP_UART_NUM, &uart_config);
    uart_driver_install(PCAP_UART_NUM, 2048, 8192, 0, NULL, 0);

    data_ring = xRingbufferCreate(DATA_RING_SIZE, RINGBUF_TYPE_NOSPLIT);
    meta_ring = xRingbufferCreate(META_RING_SIZE, RINGBUF_TYPE_NOSPLIT);
    configASSERT(data_ring != NULL && meta_ring != NULL);

    xTaskCreate(uart_tx_task, "uart_tx_task", 4096, NULL, UART_TASK_PRIO, NULL);
}
