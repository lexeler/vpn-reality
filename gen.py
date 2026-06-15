#!/usr/bin/env python3
import os, urllib.parse as up, segno

OUT = os.path.expanduser("~/Downloads/vpn-ms")
BK = os.path.join(OUT, "backup")
os.makedirs(BK, exist_ok=True)

IP = "65.21.49.140"
SNI = "www.asus.com"
PBK = "_VK6WH0goK5DmW8z49oX3bi67DLh6UflOLD0VPqG2Wo"
PATH = "%2Fce92fe0ac0bc"      # /ce92fe0ac0bc
SVC = "grpcfabe107d"

# Hysteria2 (speed profile, shared credential)
HY_PW = "d3c7c02a18fe9a8d83afeb614d8a1885"
HY_OBFS = "568ea7e99ec3e0a9b0bba466b7b3af5b"
HY_PIN = "13:5B:FA:21:FD:2A:15:78:56:B0:52:6E:68:27:03:00:EC:FB:74:53:97:96:BE:44:71:D0:2E:E8:B3:B8:2A:94"

devices = [
    ("phone",  "f1c7995a-66f2-4bf3-9340-f5a168e27135", "ceaf2d765a98365b"),
    ("laptop", "988b764f-6547-41bb-9a52-8389a2c4208d", "8e30252b88d9cf8a"),
    ("spare",  "d97d9fec-e319-4133-903a-3bab3854f187", "80a7768724e55ea3"),
]

def xhttp_link(uuid, sid, label):
    return (f"vless://{uuid}@{IP}:8443?type=xhttp&security=reality&encryption=none"
            f"&pbk={PBK}&sid={sid}&sni={SNI}&fp=chrome&path={PATH}&mode=auto#{label}")

def grpc_link(uuid, sid, label):
    return (f"vless://{uuid}@{IP}:2053?type=grpc&security=reality&encryption=none"
            f"&pbk={PBK}&sid={sid}&sni={SNI}&fp=chrome&serviceName={SVC}&mode=gun#{label}")

def hy2_link(label):
    pin = up.quote(HY_PIN, safe="")
    return (f"hysteria2://{HY_PW}@{IP}:39000/?insecure=1&obfs=salamander"
            f"&obfs-password={HY_OBFS}&pinSHA256={pin}&sni={SNI}#{label}")

L = []
L.append("=== VPN на сервере ms (65.21.49.140) ===\n")
L.append("Клиент: V2RayTun. Импорт: '+' -> Сканировать QR  ИЛИ  '+' -> Импорт из буфера (вставить ссылку).\n")
L.append("ДВА профиля на каждом устройстве — переключаешься по ситуации:")
L.append("  - ms-<устройство>            -> ОСНОВНОЙ (XHTTP). Надёжный, работает всегда. Им по умолчанию.")
L.append("  - ms-speed                   -> СКОРОСТНОЙ (Hysteria2/QUIC). Для тяжёлого видео и больших загрузок.")
L.append("    Если ms-speed не подключается -> твоя сеть режет UDP, тогда сиди на основном.")
L.append("  - backup/ms-<устройство>-bk  -> запасной (gRPC). Только если основной однажды перестанет пускать.\n")
L.append(f"--- СКОРОСТНОЙ (Hysteria2, общий для всех устройств) ---\n{hy2_link('ms-speed')}\n")

# speed QR
segno.make(hy2_link("ms-speed"), error='m').save(os.path.join(OUT, "ms-SPEED.png"), scale=9, border=3)

for name, uuid, sid in devices:
    lp = xhttp_link(uuid, sid, f"ms-{name}")
    lb = grpc_link(uuid, sid, f"ms-{name}-bk")
    segno.make(lp, error='m').save(os.path.join(OUT, f"ms-{name}.png"), scale=9, border=3)
    segno.make(lb, error='m').save(os.path.join(BK, f"ms-{name}-bk.png"), scale=9, border=3)
    L.append(f"--- {name.upper()} ---")
    L.append(f"[основной XHTTP]\n{lp}\n")
    L.append(f"[запасной gRPC]\n{lb}\n")

with open(os.path.join(OUT, "links.txt"), "w") as f:
    f.write("\n".join(L) + "\n")

print("written to:", OUT)
for root, _, files in os.walk(OUT):
    for fn in sorted(files):
        print("  ", os.path.relpath(os.path.join(root, fn), OUT))
