"""CI: talk to "pvwin console" the way the app talks to the service."""
import json
import socket
import sys


def ask(req):
    with socket.create_connection(("127.0.0.1", 47811), timeout=10) as c:
        c.sendall(json.dumps(req).encode() + b"\n")
        return json.loads(c.makefile().readline())


r = ask({"cmd": "status"})
print(r)
assert r["ok"] and r["state"] == "off" and r["version"] == int(sys.argv[1]), r
r = ask({"cmd": "connect", "envelope": "{}", "user": "a", "pass": "b"})
print(r)
assert not r["ok"] and "config" in r["error"], r          # unsigned config refused
r = ask({"cmd": "upgrade", "envelope": "{}", "path": "x"})
print(r)
assert not r["ok"], r

# shield: the program has no internet while the VPN is not connected. The
# filters are in WFP itself (not Windows Firewall rules), so this checks real
# traffic: a copy of curl.exe shielded, curl.exe itself not.
import os
import shutil
import subprocess

system32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
curl = os.path.join(system32, "curl.exe")
copy = os.path.join(os.environ.get("TEMP", r"C:\Temp"), "pvshield", "curl.exe")
os.makedirs(os.path.dirname(copy), exist_ok=True)
if not os.path.isfile(copy):
    shutil.copy(curl, copy)
URL = "https://www.google.com/generate_204"


def reaches(exe):
    r = subprocess.run([exe, "-sS", "-m", "15", "-o", "NUL", URL], capture_output=True, text=True)
    print(os.path.basename(os.path.dirname(exe)), exe, "->", r.returncode, r.stderr.strip()[:120])
    return r.returncode == 0


assert reaches(copy) and reaches(curl), "no internet on the CI machine before the shield"
r = ask({"cmd": "shield", "programs": [copy, "relative.exe", copy.upper()]})
print(r)
assert r["ok"] and len(r["shield"]) == 1, r
st = r["shield_state"]
assert st["mode"] == "wfp" and not st.get("error"), st
assert st["programs"] == 1 and st["filters"] == 8, st       # 4 layers x (loopback permit, block)
assert not reaches(copy), "the shielded program still reaches the internet"
assert reaches(curl), "a program not in the shield lost its internet"
out = subprocess.run(["netsh", "advfirewall", "firewall", "show", "rule", "name=PersianVPN Shield"],
                     capture_output=True, text=True, errors="replace").stdout
assert "curl.exe" not in out.lower(), out                   # no Windows Firewall rules any more
r = ask({"cmd": "shield", "programs": []})
assert r["ok"] and r["shield"] == [] and r["shield_state"]["filters"] == 0, r
assert reaches(copy), "the program did not get its internet back"

# hotspot sharing: the script runs (as the service user) and answers; the CI
# machine has no Wi-Fi, so the hotspot itself cannot start
import time

r = ask({"cmd": "hotspot", "on": True})
assert r["ok"] and r["hotspot"]["on"], r
h = {}
for _ in range(60):
    h = ask({"cmd": "status"})["hotspot"]
    if len(h) > 1:
        break
    time.sleep(1)
print("hotspot:", h)
assert "hotspot" in h and "shared" in h, h          # the script's own answer, not a crash
assert h["shared"] == "" and "hotspot" in h.get("error", ""), h
r = ask({"cmd": "hotspot", "on": False})
assert r["ok"] and r["hotspot"] == {"on": False}, r
print("service smoke ok")
