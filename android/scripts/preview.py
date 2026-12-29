"""Capture the actual APK and exercise profile switching on an empty emulator.
All displayed NAS metadata is explicitly marked as demo; no real credentials.
"""
import json
import pathlib
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

package = "io.github.viperboss.nknguard.debug"
output = pathlib.Path("android-preview")
output.mkdir(exist_ok=True)

def adb(*args, **kwargs):
    return subprocess.run(["adb", *args], check=True, **kwargs)

def start():
    adb("shell", "am", "start", "-n", package + "/io.github.viperboss.nknguard.ui.MainActivity")
    time.sleep(5)

def screenshot(name):
    with (output / name).open("wb") as file:
        adb("exec-out", "screencap", "-p", stdout=file)

assert subprocess.check_output(["adb", "shell", "getprop", "ro.kernel.qemu"]).strip() == b"1", "Requires a disposable emulator"
adb("install", "-r", sys.argv[1] if len(sys.argv) > 1 else "android/app/build/outputs/apk/debug/app-debug.apk")
start()
adb("shell", "am", "force-stop", package)
office = "7a1293e2-003b-4cfa-82aa-ae5e9603c3cc"
fixture = {"selected": "legacy", "entries": [
    {"id": "legacy", "name": "家庭 NAS · 演示", "nas_id": "demo-home", "address": "", "virtual_ip": "10.88.10.1"},
    {"id": office, "name": "办公室 NAS · 演示", "nas_id": "", "address": "", "virtual_ip": ""},
]}
adb("shell", f"run-as {package} sh -c 'cat > files/nas-registry.json'", input=json.dumps(fixture, ensure_ascii=False).encode())
start()
screenshot("android-home.png")
def find_text(text, scroll=True):
    for _ in range(6):
        adb("shell", "uiautomator", "dump", "/sdcard/nkg-preview.xml")
        xml = subprocess.check_output(["adb", "shell", "cat", "/sdcard/nkg-preview.xml"])
        (output / "hierarchy.xml").write_bytes(xml)
        nodes = list(ET.fromstring(xml).iter("node"))
        # Hosted emulators occasionally show a launcher ANR over our app.
        # Handle only that external process; an NKNGuard ANR must still fail.
        if any(n.get("text") == "Pixel Launcher isn't responding" for n in nodes):
            screenshot("launcher-anr.png")
            (output / "launcher-anr-logcat.txt").write_bytes(subprocess.check_output(["adb", "logcat", "-d"]))
            close = next(n for n in nodes if n.get("resource-id") == "android:id/aerr_close")
            x1, y1, x2, y2 = map(int, re.findall(r"\d+", close.get("bounds")))
            adb("shell", "input", "tap", str((x1+x2)//2), str((y1+y2)//2))
            start()
            continue
        target = next((n for n in nodes if n.get("text") == text), None)
        if target is not None:
            return target
        if not scroll:
            time.sleep(1)
            continue
        size = subprocess.check_output(["adb", "shell", "wm", "size"]).decode()
        w, h = map(int, re.findall(r"(\d+)x(\d+)", size)[-1])
        adb("shell", "input", "swipe", str(w//2), str(h*3//4), str(w//2), str(h//3), "450")
        time.sleep(1)
    raise AssertionError(f"Missing UI element: {text}")

def tap(node):
    x1, y1, x2, y2 = map(int, re.findall(r"\d+", node.get("bounds")))
    adb("shell", "input", "tap", str((x1+x2)//2), str((y1+y2)//2))

find_text("需要重新配对", scroll=False)
tap(find_text("重新配对", scroll=False))
find_text("重新配对 家庭 NAS · 演示", scroll=False)
find_text("扫描 NAS 二维码", scroll=False)
find_text("粘贴配对链接", scroll=False)
adb("shell", "input", "keyevent", "BACK")
tap(find_text("办公室 NAS · 演示"))
time.sleep(2)
(output / "switch-early-logcat.txt").write_bytes(subprocess.check_output(["adb", "logcat", "-d"]))
for _ in range(25):
    time.sleep(1)
    current = json.loads(subprocess.check_output(["adb", "shell", "run-as", package, "cat", "files/nas-registry.json"]))
    vault_ready = subprocess.run(["adb", "shell", "run-as", package, "test", "-s", f"files/nas/{office}/secrets.bin"], stdout=subprocess.DEVNULL).returncode == 0
    if current["selected"] == office and vault_ready:
        break
screenshot("android-after-switch.png")
(output / "switch-logcat.txt").write_bytes(subprocess.check_output(["adb", "logcat", "-d"]))
assert current["selected"] == office, "NAS card did not switch active profile"
assert len(current["entries"]) == 2, "Switch deleted another NAS"
adb("shell", "run-as", package, "ls", "files/secrets.bin", f"files/nas/{office}/secrets.bin")
screenshot("android-devices.png")
find_text("网络直连条件")
size = subprocess.check_output(["adb", "shell", "wm", "size"]).decode()
w, h = map(int, re.findall(r"(\d+)x(\d+)", size)[-1])
adb("shell", "input", "swipe", str(w//2), str(h*4//5), str(w//2), str(h*3//10), "450")
time.sleep(1)
screenshot("android-nat-gauge.png")

# Simulate an unavailable vault on the demo profile. A retry and cancelling
# recovery must preserve the encrypted bytes, then the original must reopen.
adb("shell", "am", "force-stop", package)
vault_path = f"files/nas/{office}/secrets.bin"
# A newly created profile must initialize its own identity before it can
# acquire a saved NAS. Set the demo metadata only after the first launch.
for entry in current["entries"]:
    if entry["id"] == office:
        entry.update(nas_id="demo-office", virtual_ip="10.88.20.1")
adb("shell", f"run-as {package} sh -c 'cat > files/nas-registry.json'", input=json.dumps(current, ensure_ascii=False).encode())
def vault_hash():
    return subprocess.check_output(["adb", "shell", "run-as", package, "sha256sum", vault_path]).split()[0]

before = vault_hash()
adb("shell", "run-as", package, "mv", vault_path, vault_path + ".fixture")
try:
    adb("shell", f"run-as {package} sh -c 'echo damaged > {vault_path}'")
    broken = vault_hash()
    start()
    tap(find_text("重试读取凭据", scroll=False))
    tap(find_text("保留旧凭据并重新配对", scroll=False))
    tap(find_text("取消", scroll=False))
    find_text("配对凭据暂不可用", scroll=False)
    assert vault_hash() == broken, "Retry or cancel replaced the original"
    screenshot("android-recover.png")
finally:
    adb("shell", "run-as", package, "mv", vault_path + ".fixture", vault_path)
tap(find_text("重试读取凭据", scroll=False))
find_text("重新配对", scroll=False)
assert vault_hash() == before
print("Native UI, pairing recovery actions and isolated NAS profile switch passed")
