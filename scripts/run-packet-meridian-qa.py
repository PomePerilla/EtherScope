"""Launch an isolated Packet Meridian preview and collect its native WebView evidence."""
import argparse
import ctypes as c
from ctypes import wintypes as w
import json
import os
from pathlib import Path
import subprocess
import time

from verify_tauri_resources import USER, tree_private, windows


def window_has_icon(hwnd):
    USER.SendMessageTimeoutW.argtypes = [
        w.HWND, w.UINT, w.WPARAM, w.LPARAM, w.UINT, w.UINT, c.POINTER(c.c_size_t)
    ]
    USER.SendMessageTimeoutW.restype = w.LPARAM
    USER.GetClassLongPtrW.argtypes = [w.HWND, c.c_int]
    USER.GetClassLongPtrW.restype = c.c_size_t
    for size in (0, 1, 2):
        icon = c.c_size_t()
        if USER.SendMessageTimeoutW(hwnd, 0x007F, size, 0, 2, 500, c.byref(icon)) and icon.value:
            return True
    return bool(USER.GetClassLongPtrW(hwnd, -14) or USER.GetClassLongPtrW(hwnd, -34))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--default-gpu", action="store_true")
    parser.add_argument("--preview", type=Path, default=Path("output/preview/3.0.0-preview.2-packet-meridian"))
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    preview = args.preview.resolve()
    env = dict(os.environ, PACKET_MERIDIAN_SETTINGS=str(output / "settings"),
               ETHERSCOPE_WEBVIEW_DATA=str(output / "webview"),
               ETHERSCOPE_GATE_EVIDENCE=str(output))
    port = 9250
    if not args.smoke:
        webview_options = (
            "" if args.default_gpu else
            "--disable-gpu --disable-gpu-compositing --process-per-site --renderer-process-limit=1 "
            "--enable-low-end-device-mode --js-flags=--optimize-for-size "
        )
        env["ETHERSCOPE_WEBVIEW_ARGS"] = (
            f"{webview_options}--remote-debugging-address=127.0.0.1 --remote-debugging-port={port}"
        )
    exe = preview / "Packet-Meridian.exe"
    command = [exe, "--open", preview / "samples/overview-local-traffic.pcap"] if args.smoke else [exe, "--ui-test"]
    host = subprocess.Popen(command, env=env)
    peak = 0
    result = 1
    native_window = None
    try:
        if args.smoke:
            until = time.monotonic() + 20
            while host.poll() is None and not windows(host.pid) and time.monotonic() < until:
                time.sleep(.1)
            hwnd, title = next((hwnd, title) for hwnd, title in windows(host.pid) if title == "Packet Meridian")
            time.sleep(1)
            native_window = {"title": title, "hasIcon": window_has_icon(hwnd)}
            peak = sum(item["private_bytes"] for item in tree_private(host.pid))
            result = 0 if native_window["hasIcon"] else 1
        else:
            with (output / "driver.log").open("w", encoding="utf-8") as log:
                driver = subprocess.Popen(
                    ["node", Path(__file__).with_name("check-packet-meridian.mjs"), str(output), str(port)],
                    stdout=log, stderr=log,
                )
                deadline = time.monotonic() + 200
                while driver.poll() is None and time.monotonic() < deadline:
                    peak = max(peak, sum(item["private_bytes"] for item in tree_private(host.pid)))
                    time.sleep(.25)
                if driver.poll() is None:
                    driver.terminate()
                result = driver.wait()
    finally:
        for hwnd, _ in windows(host.pid):
            USER.PostMessageW(hwnd, 0x10, 0, 0)
        host.wait(timeout=20)
    report = {"passed": result == 0 and host.returncode == 0, "driverExit": result,
              "hostExit": host.returncode, "peakPrivateMiB": round(peak / 1048576, 2),
              "nativeWindow": native_window}
    (output / "host.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(report)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
