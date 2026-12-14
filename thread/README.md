# Thread Capture V2.3 — ESP32-C6

Baseline kiểm chứng nguyên lý của Testbed Matter: ESP-IDF v5.5.3, OpenThread, capture tại giao diện driver IEEE 802.15.4, không bật promiscuous mode. UART0 921600 baud, 8N1, TX GPIO16 / RX GPIO17, hàng đợi khoảng 48 KiB, CRC16. PCAPNG + IEEE 802.15.4 TAP (283), raw CSV và summary CSV.

## Source và cấu hình

- capture.c / capture.h: 5 linker wrapper, metadata, đo capture_us và task UART.
- esp_ot_cli.c: Auto Start từ dataset NVS, task ICMPv6 tự động (8,16,32,48,64,80,96 byte; 50 lần gửi mỗi mức, cách nhau 200 ms).
- setup.py: tạo project DUT từ ot_cli chính thức, giữ SDK nguyên vẹn; địa chỉ peer được cấu hình khi tạo project.
- receive_tap.py: giải mã binary record, CRC, sequence, PCAPNG/TAP, CSV.

## Build trên Windows

Trong ESP-IDF PowerShell v5.5.3, tại thư mục thread:

```powershell
python -m pip install -r requirements.txt
python setup.py thread_dut --peer-ip <IPv6-cua-board-B>
cd thread_dut
$env:IDF_TARGET = "esp32c6"
idf.py set-target esp32c6
idf.py menuconfig
idf.py build
idf.py -p COM12 flash
```

Thay IPv6 và COM12 bằng giá trị thực tế; không nhập dấu ngoặc nhọn. Kiểm tra OpenThread native radio, Network Auto Start=y, CLI=n, CLI ESP Extension=n, console chính USB Serial/JTAG, secondary console None. UART0 dành riêng cho capture. Không erase-flash nếu cần giữ dataset NVS.

Board B: ví dụ ot_cli nguyên bản, UART console, Auto Start=y. Hai board cần cùng Operational Dataset. Với thiết bị chưa có dataset, tạm bật CLI để provision dataset và lưu NVS, sau đó tắt CLI/extension ở DUT và build/flash lại. Dùng nguồn ổn định. Không commit dataset chứa network key.

## Capture

Cấp nguồn B, cắm UART của A, đóng monitor trên cổng đó, chạy từ thư mục thread:

```powershell
python -u receive_tap.py COM12 --baud 921600 --prefix thread_test
```

Reset A sau khi Python mở COM. Task chờ mạng attach và thời gian ổn định trước khi phát ping. Sau khi bài test kết thúc, Ctrl+C để hoàn tất .pcapng, _raw.csv và _summary.csv. Mở PCAPNG bằng Wireshark; RSSI/LQI chỉ có ý nghĩa với RX và RX_ACK. Channel TX_OK có thể chưa có. Packet comments lưu metadata riêng.

## Phạm vi đo

TX_REQUEST là capture trước API transmit, RX là capture tại receive_done. TX_OK/TX_FAIL ghi kết quả driver, RX_ACK ghi ACK nhận. PCAPNG mặc định chỉ xuất TX_OK/RX/RX_ACK; --requests thay TX_OK bằng TX_REQUEST. capture_us đo từ trước lock tới sau copy/metadata, không gồm công bố slot cuối, unlock, UART hay thời gian trên sóng. MAC frame tối đa 125 byte không FCS. TX buffer không nhất thiết giống dữ liệu trên sóng sau bảo mật phần cứng.

## Trạng thái

Bản tái lập từ source đã trao đổi và các thay đổi đã kiểm thử trên hai board: 921600 baud, CLI/extension tắt, task auto ping bật, PCAPNG/TAP. Test 04 báo drop/gaps/bad records = 0; TX/RX trung bình khoảng 9 microsecond trong phạm vi đo trên. Đây không phải cam kết không mất frame vô tuyến. Chưa build lại bản đóng gói GitHub; chưa có Wireshark live, UDP benchmark, tách file theo boot epoch hoặc đo toàn bộ wrapper. Không chứa dataset, log/capture thực nghiệm, build artifacts hay địa chỉ riêng của peer.
