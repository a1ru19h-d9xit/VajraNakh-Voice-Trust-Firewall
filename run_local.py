from __future__ import annotations

import socket
import webbrowser

import uvicorn


def lan_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


if __name__ == "__main__":
    local = "http://127.0.0.1:8000"
    lan = f"http://{lan_ip()}:8000"
    print("\nVAJRANAKH Local Beta")
    print(f"Local: {local}")
    print(f"LAN share: {lan}")
    print("Press Ctrl+C to stop.\n")
    try: webbrowser.open(local)
    except Exception: pass
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=False)
