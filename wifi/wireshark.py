import csv
import statistics
import struct
import subprocess
from collections import Counter, defaultdict
import serial

COM_PORT = "COM5"
BAUD_RATE = 921600
WIRESHARK_PATH = r"G:\Wireshark\Wireshark.exe"

# Khung UART từ ESP32: SYNC (2B) | len (u16 LE) | t0_us (i64 LE) | capture_us (u32 LE) | data[len]
SYNC = b"\xa5\x5a"
UART_HDR_SIZE = 16
MIN_FRAME = 14
MAX_FRAME = 2000
MAX_CAPTURE_US = 1_000_000


def _pad4(b):
    return b + b"\x00" * (-len(b) % 4)


def _block(block_type, body):
    total = 12 + len(body)
    return struct.pack("<II", block_type, total) + body + struct.pack("<I", total)


def pcapng_header():
    shb = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = _block(0x00000001, struct.pack("<HHI", 1, 0, 65535))  # LINKTYPE_ETHERNET
    return shb + idb


def pcapng_packet(t0_us, data, comment):
    """Đóng gói Enhanced Packet Block dùng timestamp thật t0_us của ESP32 + comment"""
    c = comment.encode("utf-8")
    opts = struct.pack("<HH", 1, len(c)) + _pad4(c) + struct.pack("<HH", 0, 0)
    body = (
        struct.pack(
            "<IIIII",
            0,
            (t0_us >> 32) & 0xFFFFFFFF,
            t0_us & 0xFFFFFFFF,
            len(data),
            len(data),
        )
        + _pad4(data)
        + opts
    )
    return _block(0x00000006, body)


class FrameParser:
    """Tách khung từ Serial, tự động đồng bộ lại theo 0xA5 0x5A nếu rớt byte"""

    def __init__(self):
        self.buf = bytearray()

    def feed(self, chunk):
        self.buf.extend(chunk)
        out = []
        buf = self.buf
        while True:
            idx = buf.find(SYNC)
            if idx < 0:
                del buf[:-1]
                break
            if idx > 0:
                del buf[:idx]
            if len(buf) < UART_HDR_SIZE:
                break

            frame_len, t0_us, capture_us = struct.unpack_from("<HqI", buf, 2)
            if (
                frame_len < MIN_FRAME
                or frame_len > MAX_FRAME
                or t0_us < 0
                or capture_us > MAX_CAPTURE_US
            ):
                del buf[:1]
                continue

            end = UART_HDR_SIZE + frame_len
            if len(buf) < end:
                break

            out.append((t0_us, capture_us, bytes(buf[UART_HDR_SIZE:end])))
            del buf[:end]
        return out


def detect_protocol(payload):
    if len(payload) < 14:
        return "UNKNOWN"
    eth_type = struct.unpack(">H", payload[12:14])[0]
    if eth_type == 0x0806:
        return "ARP"
    if eth_type == 0x888E:
        return "EAPOL"
    if eth_type == 0x86DD:
        return "IPv6"
    if eth_type == 0x0800 and len(payload) >= 24:
        proto = payload[23]
        if proto == 1:
            return "ICMP"
        if proto == 6:
            return "TCP"
        if proto == 17:
            return "UDP"
        return f"IPv4({proto})"
    return f"0x{eth_type:04X}"


def export_reports(records):
    if not records:
        print("[-] Chưa thu thập được gói tin hợp lệ nào.")
        return

    mac_counter = Counter()
    for r in records:
        mac_counter[r["src_mac"]] += 1
        if r["dst_mac"] != "ff:ff:ff:ff:ff:ff":
            mac_counter[r["dst_mac"]] += 1
    esp_mac = mac_counter.most_common(1)[0][0]

    for r in records:
        r["direction"] = "TX" if r["src_mac"] == esp_mac else "RX"

    raw_file = "esp32_capture_raw.csv"
    with open(raw_file, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow([
            "STT", "Chieu", "Giao_Thuc", "Kich_Thuoc_Bytes",
            "Timestamp_ESP32_s", "Thoi_Gian_Capture_us"
        ])
        for idx, r in enumerate(records, start=1):
            writer.writerow([
                idx,
                r["direction"],
                r["protocol"],
                r["orig_len"],
                round(r["t0_us"] / 1_000_000.0, 6),
                r["capture_us"],
            ])

    groups = defaultdict(list)
    for r in records:
        groups[(r["direction"], r["protocol"], r["orig_len"])].append(r["capture_us"])

    summary_file = "esp32_capture_summary.csv"
    summary_rows = []
    for (direction, proto, size), vals in sorted(groups.items()):
        summary_rows.append([
            direction,
            proto,
            size,
            len(vals),
            min(vals),
            round(statistics.mean(vals), 2),
            max(vals),
        ])

    with open(summary_file, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow([
            "Chieu", "Giao_Thuc", "Kich_Thuoc_Bytes", "So_Goi",
            "Capture_Min_us", "Capture_TB_us", "Capture_Max_us"
        ])
        writer.writerows(summary_rows)

    print("\n" + "=" * 82)
    print(f" THỐNG KÊ THỜI GIAN CAPTURE() (MAC ESP32: {esp_mac} | Tổng: {len(records)} gói)")
    print("=" * 82)
    print(f"{'Chiều':<7} {'Proto':<8} {'Size(B)':<9} {'Số gói':<8} {'Min(us)':<11} {'TB(us)':<11} {'Max(us)':<11}")
    print("-" * 82)
    for row in summary_rows:
        print(f"{row[0]:<7} {row[1]:<8} {row[2]:<9} {row[3]:<8} {row[4]:<11} {row[5]:<11} {row[6]:<11}")
    print("=" * 82)
    print(f"[✓] Đã lưu chi tiết từng gói : {raw_file}")
    print(f"[✓] Đã lưu bảng tổng hợp    : {summary_file}\n")


def main():
    print(f"[+] Mở kết nối Serial {COM_PORT} ({BAUD_RATE} baud)...")
    try:
        ser = serial.Serial(COM_PORT, BAUD_RATE, timeout=0.05)
    except Exception as e:
        print(f"[-] Lỗi mở cổng Serial: {e}")
        return

    proc = subprocess.Popen([WIRESHARK_PATH, "-k", "-i", "-"], stdin=subprocess.PIPE)
    proc.stdin.write(pcapng_header())
    proc.stdin.flush()

    parser = FrameParser()
    records = []
    print("[+] Đang nhận dữ liệu thô từ ESP32 và đóng gói PCAPNG sang Wireshark... Nhấn Ctrl+C để dừng.")

    try:
        while True:
            chunk = ser.read(max(1, ser.in_waiting))
            if not chunk:
                continue

            for t0_us, capture_us, frame in parser.feed(chunk):
                if proc.poll() is None:
                    try:
                        pkt = pcapng_packet(t0_us, frame, f"capture_us={capture_us}")
                        proc.stdin.write(pkt)
                        proc.stdin.flush()
                    except OSError:
                        pass

                dst_mac = ":".join(f"{b:02x}" for b in frame[0:6])
                src_mac = ":".join(f"{b:02x}" for b in frame[6:12])
                records.append({
                    "src_mac": src_mac,
                    "dst_mac": dst_mac,
                    "protocol": detect_protocol(frame),
                    "orig_len": len(frame),
                    "t0_us": t0_us,
                    "capture_us": capture_us,
                })
    except KeyboardInterrupt:
        print("\n[!] Đã dừng thu thập dữ liệu.")
    finally:
        ser.close()
        if proc.poll() is None:
            proc.terminate()
        export_reports(records)


if __name__ == "__main__":
    main()
