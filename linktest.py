#!/usr/bin/env python3
# Parse a real vless:// link -> xray client config (validates the delivered link format)
import sys, json, urllib.parse as up

def link_to_config(link, socks_port):
    u = up.urlsplit(link)
    uuid = u.username
    host = u.hostname
    port = u.port
    q = dict(up.parse_qsl(u.query))
    net = q.get("type", "tcp")
    stream = {
        "network": net,
        "security": q.get("security", "none"),
        "realitySettings": {
            "serverName": q.get("sni", ""),
            "fingerprint": q.get("fp", "chrome"),
            "publicKey": q.get("pbk", ""),
            "shortId": q.get("sid", ""),
        },
    }
    if net == "xhttp":
        stream["xhttpSettings"] = {"path": up.unquote(q.get("path", "/")), "mode": q.get("mode", "auto")}
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": q.get("serviceName", ""),
                                  "multiMode": q.get("mode") == "multi"}
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": socks_port, "protocol": "socks",
                      "settings": {"udp": True}}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{"address": host, "port": port,
                                    "users": [{"id": uuid, "encryption": "none"}]}]},
            "streamSettings": stream,
        }],
    }

if __name__ == "__main__":
    link = sys.argv[1]
    port = int(sys.argv[2])
    print(json.dumps(link_to_config(link, port)))
