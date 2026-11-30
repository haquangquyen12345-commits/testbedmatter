#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/ringbuf.h"
#include "driver/uart.h"
#include "esp_system.h"
#include "esp_mac.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "nvs_flash.h"
#include "esp_netif.h"
#include "lwip/sockets.h"

#define WIFI_SSID "P405"
#define WIFI_PASS "77777777"

#define TARGET_IP "192.168.1.11"
#define TARGET_PORT 8080

#define MAX_FRAME 2000
#define RINGBUF_SIZE (48 * 1024) // Tăng lên 48KB để không tràn khi bắn gói 1442B

#define PCAP_UART_NUM UART_NUM_0
#define UART_TX_BUF_SIZE 8192
#define UART_TASK_PRIO (tskIDLE_PRIORITY + 1) // Ưu tiên thấp nhất: chỉ đẩy UART khi CPU rảnh

#define TIME_PENDING 0xFFFFFFFFu

// Item trong Ringbuffer & UART: total_us (4B LE) | raw_frame[len]
typedef struct __attribute__((packed))
{
    uint32_t total_us;
    uint8_t data[];
} cap_item_t;

static RingbufHandle_t s_rb = NULL;

// Hàm capture() theo cách của Minh: đo trọn từ đầu hàm tới SAU xRingbufferSendComplete
static __attribute__((noinline)) void capture(const void *buf, size_t len)
{
    if (buf == NULL || len < 14 || len > MAX_FRAME || s_rb == NULL)
        return;

    int64_t t0 = esp_timer_get_time();

    cap_item_t *item;
    if (xRingbufferSendAcquire(s_rb, (void **)&item, sizeof(cap_item_t) + len, 0) != pdTRUE)
        return; // Ring đầy -> bỏ qua ngay, không chặn CPU

    memcpy(item->data, buf, len);
    item->total_us = TIME_PENDING;
    xRingbufferSendComplete(s_rb, item);

    __atomic_store_n(&item->total_us, (uint32_t)(esp_timer_get_time() - t0), __ATOMIC_RELEASE);
}

// --- CÁC HÀM HOOK LWIP / WI-FI ---
extern esp_err_t __real_esp_netif_receive(esp_netif_t *n, void *buffer, size_t len, void *eb);
esp_err_t __wrap_esp_netif_receive(esp_netif_t *n, void *buffer, size_t len, void *eb)
{
    capture(buffer, len);
    return __real_esp_netif_receive(n, buffer, len, eb);
}

extern esp_err_t __real_esp_wifi_internal_tx(wifi_interface_t ifx, void *buffer, uint16_t len);
esp_err_t __wrap_esp_wifi_internal_tx(wifi_interface_t ifx, void *buffer, uint16_t len)
{
    capture(buffer, len);
    return __real_esp_wifi_internal_tx(ifx, buffer, len);
}

extern esp_err_t __real_esp_wifi_internal_tx_by_ref(wifi_interface_t ifx, void *buffer, size_t len, void *netstack_buf);
esp_err_t __wrap_esp_wifi_internal_tx_by_ref(wifi_interface_t ifx, void *buffer, size_t len, void *netstack_buf)
{
    capture(buffer, len);
    return __real_esp_wifi_internal_tx_by_ref(ifx, buffer, len, netstack_buf);
}

// Task nền ưu tiên thấp nhất: đóng khung [A5 5A | len (2B) | total_us (4B) | data] gửi lên PC
static void uart_tx_task(void *pv)
{
    while (1)
    {
        size_t size = 0;
        cap_item_t *item = (cap_item_t *)xRingbufferReceive(s_rb, &size, portMAX_DELAY);
        if (item == NULL)
            continue;

        for (int spin = 0; __atomic_load_n(&item->total_us, __ATOMIC_ACQUIRE) == TIME_PENDING; spin++)
        {
            if (spin > 1000)
                vTaskDelay(1);
        }

        size_t len = size - sizeof(cap_item_t);
        uint8_t hdr[4] = {0xA5, 0x5A, (uint8_t)(len & 0xFF), (uint8_t)(len >> 8)};
        uart_write_bytes(PCAP_UART_NUM, (const char *)hdr, sizeof(hdr));
        uart_write_bytes(PCAP_UART_NUM, (const char *)item, size);
        vRingbufferReturnItem(s_rb, item);
    }
}

// Task phát tải UDP thử nghiệm chiều TX (đã lược bỏ các biến rec/stats_task của Nhi)
static void test_tx_task(void *pv)
{
    vTaskDelay(pdMS_TO_TICKS(5000)); // Chờ 5s để PC mở xong hoàn toàn Wireshark pipe

    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
    if (sock < 0)
    {
        vTaskDelete(NULL);
        return;
    }

    struct sockaddr_in dest_addr = {
        .sin_addr.s_addr = inet_addr(TARGET_IP),
        .sin_family = AF_INET,
        .sin_port = htons(TARGET_PORT),
    };

    // Gửi 1 gói mồi 4 bytes để router giải quyết xong ARP trước khi vào 50 gói test đầu tiên
    sendto(sock, "INIT", 4, 0, (struct sockaddr *)&dest_addr, sizeof(dest_addr));
    vTaskDelay(pdMS_TO_TICKS(200));

    int test_sizes[] = {32, 64, 128, 256, 512, 1024, 1400};
    size_t num_sizes = sizeof(test_sizes) / sizeof(test_sizes[0]);

    uint8_t *tx_buf = malloc(1400);
    if (tx_buf != NULL)
    {
        memset(tx_buf, 0xAA, 1400);
        for (size_t s = 0; s < num_sizes; s++)
        {
            int current_size = test_sizes[s];
            for (int i = 0; i < 50; i++)
            {
                sendto(sock, tx_buf, current_size, 0, (struct sockaddr *)&dest_addr, sizeof(dest_addr));
                vTaskDelay(pdMS_TO_TICKS(15));
            }
            vTaskDelay(pdMS_TO_TICKS(200));
        }
        vTaskDelay(pdMS_TO_TICKS(10000)); // Giữ socket thêm 10s chờ các gói phản hồi về hết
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
        esp_wifi_set_ps(WIFI_PS_NONE);
        xTaskCreate(test_tx_task, "test_tx_task", 4096, NULL, 5, NULL);
    }
}

static void wifi_init_sta(void)
{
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
    esp_wifi_set_max_tx_power(56);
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

    wifi_init_sta();

    uart_config_t uart_config = {
        .baud_rate = 921600,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE};
    uart_param_config(PCAP_UART_NUM, &uart_config);
    uart_driver_install(PCAP_UART_NUM, 4096, UART_TX_BUF_SIZE, 0, NULL, 0);

    s_rb = xRingbufferCreate(RINGBUF_SIZE, RINGBUF_TYPE_NOSPLIT);
    ESP_ERROR_CHECK(s_rb ? ESP_OK : ESP_ERR_NO_MEM);
    xTaskCreate(uart_tx_task, "uart_tx_task", 4096, NULL, UART_TASK_PRIO, NULL);
}
