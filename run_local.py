from __future__ import annotations

import os
import socket
import threading
import time
import urllib.request
import webbrowser

import uvicorn


def lan_ip() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("1.1.1.1", 80))
        return sock.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"
    finally:
        sock.close()


def port_is_free(port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        return sock.connect_ex(("127.0.0.1", port)) != 0
    finally:
        sock.close()


def choose_port() -> int:
    requested = int(os.getenv("VAJRANAKH_PORT", "8000"))
    if port_is_free(requested):
        return requested
    for port in range(requested + 1, requested + 21):
        if port_is_free(port):
            print(f"Port {requested} is busy; using {port} instead.")
            return port
    raise RuntimeError("No free local port found between 8000 and 8020")


def open_when_ready(url: str) -> None:
    health = url + "/api/health"
    for _ in range(150):
        try:
            with urllib.request.urlopen(health, timeout=0.5) as response:
                if response.status == 200:
                    time.sleep(0.15)
                    try:
                        webbrowser.open(url)
                    except Exception:
                        pass
                    return
        except Exception:
            time.sleep(0.1)
    print(f"\nServer did not become ready automatically. Open {url} manually and check the terminal for errors.\n")


if __name__ == "__main__":
    port = choose_port()
    local = f"http://127.0.0.1:{port}"
    lan = f"http://{lan_ip()}:{port}"

    os.environ["APP_ORIGIN"] = local

    print("\n" + "=" * 62)
    print("VAJRANAKH Local Beta")
    print("=" * 62)
    print(f"Local URL : {local}")
    print(f"LAN share : {lan}")
    print("Keep this terminal window open while using the app.")
    print("Press Ctrl+C to stop.\n")

    threading.Thread(target=open_when_ready, args=(local,), daemon=True).start()
    uvicorn.run("app.main:app", host="0.0.0.0", port=port, reload=False, access_log=True)
