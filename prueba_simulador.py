import base64
import hmac
import os
import threading
import time
from http.client import HTTPConnection
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import esp32_simulador as sim


def request(path, context, key, expected=200):
    signature = hmac.digest(key, context.encode(), "sha256").hex()
    client = HTTPConnection(*server.server_address, timeout=3)
    client.request("GET", path + "&sig=" + signature)
    response = client.getresponse()
    data = response.read()
    client.close()
    assert response.status == expected, response.status
    if expected == 200:
        frame = base64.b64decode(data)
        aes = AESGCM(hmac.digest(key, b"U3 telemetry AES-256-GCM", "sha256"))
        return aes.decrypt(frame[:12], frame[12:], context.encode()).decode()


def status():
    nonce = os.urandom(16).hex()
    return request(f"/status?nonce={nonce}&rol=operador",
                   f"STATUS;{nonce};operador", sim.MONITOR_KEY)


if __name__ == "__main__":
    sim.ADMIN_KEY, sim.MONITOR_KEY = os.urandom(32), os.urandom(32)
    with sim.ThreadingHTTPServer(("127.0.0.1", 0), sim.ESP32Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            boot = status().split(";")[1]
            path = f"/cmd?accion=LUZ_ON&n=1&boot={boot}"
            context = f"CMD;LUZ_ON;1;{boot};admin"
            request(path, context, sim.MONITOR_KEY, 401)
            assert request(path, context, sim.ADMIN_KEY) == "ACK;LUZ_ON;1;OK"
            request(path, context, sim.ADMIN_KEY, 409)
            assert status() == f"STATUS;{boot};1;0;1;0"
            time.sleep(10.1)
            assert status() == f"STATUS;{boot};1;0;0;0"
            print("OK")
        finally:
            server.shutdown()
