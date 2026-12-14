"""Create DUT from ESP-IDF v5.5.3 ot_cli; leave SDK untouched."""
import argparse, ipaddress, os, pathlib, re, shutil

p = argparse.ArgumentParser()
p.add_argument("output")
p.add_argument("--peer-ip", required=True, type=ipaddress.IPv6Address)
a = p.parse_args()
base = pathlib.Path(__file__).resolve().parent
src = pathlib.Path(os.environ["IDF_PATH"]) / "examples/openthread/ot_cli"
out = pathlib.Path(a.output).resolve()
if out.exists():
    raise SystemExit(f"Output already exists: {out}")
cm = (src / "main/CMakeLists.txt").read_text()
if 'INCLUDE_DIRS ".")' not in cm or '"esp_ot_cli.c"' not in cm:
    raise SystemExit("Unexpected ot_cli layout; use ESP-IDF v5.5.3")
shutil.copytree(src, out, ignore=shutil.ignore_patterns("build", "sdkconfig", "sdkconfig.old", "managed_components", "dependencies.lock"))
for name in ("capture.c", "capture.h"):
    shutil.copy2(base / name, out / "main" / name)
main = (base / "esp_ot_cli.c").read_text().replace("PEER_IP_CONFIGURE_VIA_SETUP", str(a.peer_ip))
(out / "main/esp_ot_cli.c").write_text(main)
cm = cm.replace('"esp_ot_cli.c"', '"esp_ot_cli.c" "capture.c"').replace('INCLUDE_DIRS ".")', 'INCLUDE_DIRS "."\n PRIV_REQUIRES ieee802154 esp_timer esp_driver_uart)')
for name in ("transmit", "transmit_at", "receive_done", "transmit_done", "transmit_failed"):
    cm += '\ntarget_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=esp_ieee802154_' + name + '")'
(out / "main/CMakeLists.txt").write_text(cm + "\n")
f = out / "sdkconfig.defaults"
settings = {
    "ESP_CONSOLE_USB_SERIAL_JTAG": "y",
    "ESP_CONSOLE_SECONDARY_NONE": "y",
    "OPENTHREAD_NETWORK_AUTO_START": "y",
    "OPENTHREAD_CLI": "n",
    "OPENTHREAD_CLI_ESP_EXTENSION": "n",
}
s = f.read_text()
s = "\n".join(line for line in s.splitlines() if not any(re.match(r"(?:# )?CONFIG_" + k + r"(?:=| is not set)", line) for k in settings))
f.write_text(s + "\n" + "".join(f"CONFIG_{k}={v}\n" for k, v in settings.items()))
print(out)
