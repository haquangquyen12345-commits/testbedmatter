import socket
import struct
import subprocess
import threading
import time
import pandas as pd
import serial
from tabulate import tabulate

# ================= CẤU HÌNH HỆ THỐNG =================
COM_PORT = "COM5"
BAUD_RATE = 921600
PC_IP = "192.168.1.11"                          # IPv4 của PC
UDP_PORT = 8080
WIRESHARK_PATH = r"G:\Wireshark\Wireshark.exe"
RESET_ESP32 = True
# =====================================================

SYNC_PKT = b"\xa5\x5a"
HDR_SIZE = 4        # sync (2B) + len (2B)
DUR_SIZE = 4        # total_us (u32 LE)
MIN_FRAME = 14
MAX_FRAME = 2000

TEST_SIZES = [32, 64, 128, 256, 512, 1024, 1400]
PACKETS_PER_SIZE = 50
TEST_FRAME_SIZES = {s + 42 for s in TEST_SIZES} # 74, 106, 170, 298, 554, 1066, 1442

PCAP_GLOBAL_HDR = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


class WiresharkSink:
    def __init__(self):
        self.proc = subprocess.Popen([WIRESHARK_PATH, "-k", "-i", "-"], stdin=subprocess.PIPE)
        self._write(PCAP_GLOBAL_HDR)

    def _write(self, data):
        if self.proc.poll() is not None:
            return
        try:
            self.proc.stdin.write(data)
            self.proc.stdin.flush()
        except OSError:
            pass

    def send(self, ts, frame):
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        self._write(struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame)

    def close(self):
        if self.proc.poll() is None:
            self.proc.terminate()


class StreamParser:
    """Tách khung [A5 5A | len (2B) | total_us (4B) | frame[len]]"""
    def __init__(self):
        self.buf = bytearray()

    def feed(self, chunk):
        self.buf.extend(chunk)
        buf = self.buf
        items = []
        while True:
            i = buf.find(SYNC_PKT)
            if i < 0:
                del buf[:-1]
                break
            if i > 0:
                del buf[:i]
            if len(buf) < HDR_SIZE:
                break

            frame_len = struct.unpack_from("<H", buf, 2)[0]
            if frame_len < MIN_FRAME or frame_len > MAX_FRAME:
                del buf[:1]
                continue

            total_pkt_len = HDR_SIZE + DUR_SIZE + frame_len
            if len(buf) < total_pkt_len:
                break

            total_us = struct.unpack_from("<I", buf, HDR_SIZE)[0]
            frame = bytes(buf[HDR_SIZE + DUR_SIZE : total_pkt_len])
            items.append((total_us, frame))
            del buf[:total_pkt_len]
        return items


def classify_udp_packet(frame):
    """Phân loại gói tin test UDP cổng 8080: trả về ('TEST_TX' | 'TEST_RX' | None)"""
    if len(frame) < 42 or frame[12:14] != b"\x08\x00" or frame[23] != 17:
        return None
    src_ip = socket.inet_ntoa(frame[26:30])
    dst_ip = socket.inet_ntoa(frame[30:34])
    sp, dp = struct.unpack("!HH", frame[34:38])
    if sp != UDP_PORT and dp != UDP_PORT:
        return None
    if dst_ip == PC_IP:
        return "TEST_TX"
    if src_ip == PC_IP:
        return "TEST_RX"
    return None


def udp_sender_thread(esp32_ip):
    """Tự động phát 350 gói UDP từ PC sang IP động vừa nhận của ESP32"""
    print(f"\n[>>>] ĐÃ NHẬN DIỆN IP ESP32 = {esp32_ip}. BẮT ĐẦU BẮN UDP TEST RX...")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for size in TEST_SIZES:
        payload = b"A" * size
        print(f"      -> Bắn {PACKETS_PER_SIZE} gói kích thước {size} bytes...")
        for _ in range(PACKETS_PER_SIZE):
            sock.sendto(payload, (esp32_ip, UDP_PORT))
            time.sleep(0.02)
        time.sleep(0.25)
    sock.close()
    print("[✓] Đã bắn xong toàn bộ luồng UDP RX. Chờ 2 giây rồi nhấn Ctrl+C để xuất 4 file CSV.\n")


def export_four_tables(records):
    if not records:
        print("[-] Chưa thu được mẫu đo UDP nào.")
        return
    df = pd.DataFrame(records)
    print("\n" + "=" * 85)
    print("           BÁO CÁO THỐNG KÊ ĐỘ TRỄ HÀM CAPTURE() (TEST TX / RX)")
    print("=" * 85)
    for name, direction, label in (
        ("tx", "TEST_TX", "CHIỀU PHÁT (TEST_TX)"),
        ("rx", "TEST_RX", "CHIỀU NHẬN (TEST_RX)"),
    ):
        sub = df[df["direction"] == direction].drop(columns=["direction"]).reset_index(drop=True)
        if sub.empty:
            print(f"\n[-] Không có dữ liệu {label}.")
            continue
        sub.insert(0, "STT", sub.index + 1)
        sub.columns = ["STT", "Kich_Thuoc_Bytes", "Thoi_Gian_Sec", "Do_Tre_us"]

        summ = (
            sub.groupby("Kich_Thuoc_Bytes")["Do_Tre_us"]
            .agg(
                So_Goi_Bat_Duoc="count",
                Min_us="min",
                Max_us="max",
                Trung_Binh_us="mean",
                Do_Lech_Chuan_us="std",
            )
            .reset_index()
        )
        summ["Trung_Binh_us"] = summ["Trung_Binh_us"].round(2)
        summ["Do_Lech_Chuan_us"] = summ["Do_Lech_Chuan_us"].round(2)

        sub.to_csv(f"capture_test_{name}_raw.csv", index=False, encoding="utf-8-sig")
        summ.to_csv(f"capture_test_{name}_summary.csv", index=False, encoding="utf-8-sig")

        print(f"\n[BẢNG THỐNG KÊ {label}]:")
        print(tabulate(summ, headers="keys", tablefmt="grid", showindex=False))
        print(f"--> [✓] Đã lưu capture_test_{name}_raw.csv ({len(sub)} gói) & capture_test_{name}_summary.csv")
    print("\n" + "=" * 85 + "\n")


def main():
    ser = serial.Serial(COM_PORT, BAUD_RATE, timeout=0.05)
    sink = WiresharkSink()

    if RESET_ESP32:
        ser.setDTR(False)
        ser.setRTS(True)
        time.sleep(0.1)
        ser.setRTS(False)
        time.sleep(0.05)
        ser.reset_input_buffer()

    parser = StreamParser()
    records = []
    rx_started = False
    t0_pc = time.time()

    print("[+] Đang thu thập dữ liệu liên tục từ ESP32... Đợi luồng bắn xong rồi nhấn Ctrl+C để xuất CSV.\n")
    try:
        while True:
            chunk = ser.read(max(1, ser.in_waiting))
            if not chunk:
                continue
            now = time.time()
            for total_us, frame in parser.feed(chunk):
                sink.send(now, frame)

                direction = classify_udp_packet(frame)
                if direction and len(frame) in TEST_FRAME_SIZES:
                    # Tự động lấy IP động của ESP32 từ gói TEST_TX đầu tiên nó gửi sang PC
                    if direction == "TEST_TX" and not rx_started:
                        rx_started = True
                        esp_ip = socket.inet_ntoa(frame[26:30])
                        threading.Thread(target=udp_sender_thread, args=(esp_ip,), daemon=True).start()

                    records.append({
                        "direction": direction,
                        "orig_len": len(frame),
                        "ts_sec": round(now - t0_pc, 6),
                        "exec_us": total_us,
                    })
    except KeyboardInterrupt:
        print("\n[!] Dừng thu thập và xuất báo cáo...")
    finally:
        ser.close()
        sink.close()
        export_four_tables(records)


if __name__ == "__main__":
    main()
