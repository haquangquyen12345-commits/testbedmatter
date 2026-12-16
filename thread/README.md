# Thread Capture V2.7 — ESP32-C6

Baseline kiểm chứng nguyên lý của Testbed Matter: ESP-IDF v5.5.3, OpenThread, capture tại giao diện driver IEEE 802.15.4, không bật promiscuous mode. UART0 921600 baud, 8N1, TX GPIO16 / RX GPIO17, hàng đợi khoảng 48 KiB, CRC16. PCAPNG + IEEE 802.15.4 TAP (283), raw CSV và summary CSV.

## Source và cấu hình

- capture.c / capture.h: 5 linker wrapper (3 hook capture, 2 chuyển tiếp), queue thô DRAM, đo capture_us tại wrapper và task UART.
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
python -u receive_tap.py COM12 --baud 921600 --requests --prefix test08_v27
```

Reset A sau khi Python mở COM. Task chờ mạng attach và thời gian ổn định trước khi phát ping. Sau khi bài test kết thúc, Ctrl+C để hoàn tất .pcapng, _raw.csv và _summary.csv. Mở PCAPNG bằng Wireshark; RSSI/LQI chỉ có ý nghĩa với RX. Packet comments lưu metadata riêng.

## Phạm vi đo V2.7

Chỉ capture TX_REQUEST và RX; callback TX completion/failure chuyển tiếp nguyên bản. Bắt buộc dùng `--requests` để xuất TX_REQUEST vào PCAPNG. TX_REQUEST không xác nhận truyền thành công. Không suy ra tỷ lệ MAC retry/failure từ bản này.

`capture_us` đo tại wrapper từ trước lấy channel (TX) hoặc gọi capture (RX) đến sau khi capture_frame trả về: kiểm tra đầu vào, lock, chọn slot, memcpy prefix + MAC không FCS, snapshot metadata cần thiết, publish queue, unlock. Không gồm thao tác atomic cuối để công bố thời gian, driver gốc, UART hoặc toàn bộ tác động gián tiếp của task nền. Record pending không được consumer giải phóng trước khi thời gian hoàn tất. Queue thô cấp phát tĩnh trong DRAM với ngân sách 48 KiB, số slot tính theo sizeof(capture_slot_t). Task UART tạo record wire 38 byte header, chuyển length PSDU thành MAC length, tính CRC16 và gửi UART; định dạng parser không đổi. Không đọc hai vị trí FCS (TX có thể chưa có FCS thực).

## Trạng thái

V2.7 chưa build bằng ESP-IDF v5.5.3 hoặc flash/benchmark trên board; cần kiểm tra map/ELF cho IRAM và các hàm con, atomic, và chạy kiểm thử. Không dùng kết quả V2.3/V2.5 làm số liệu V2.7. Không chứa dataset hoặc log thực nghiệm. Để đánh giá ảnh hưởng mạng, cần đo đối chứng capture bật/tắt với cùng tải và cấu hình.
