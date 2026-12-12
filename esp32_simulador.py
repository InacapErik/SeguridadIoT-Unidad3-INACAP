import base64
import hashlib
import hmac
import os
import re
from getpass import getpass
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def read_key(role):
    value = getpass(f"Clave hexadecimal de {role}: ")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        sys.exit("Se requieren 64 caracteres hexadecimales.")
    return bytes.fromhex(value)


BOOT_ID = os.urandom(16).hex()
last_counter = 0
motion_events = 0
motion = False
motion_until = 0.0
light = False
light_since = 0.0
lock = threading.Lock()


def sign_hmac(key: bytes, message: str) -> str:
    return hmac.new(key, message.encode("ascii"), hashlib.sha256).hexdigest()


def seal_frame(key: bytes, context: str, plain: str) -> str:
    enc_key = hmac.new(key, b"U3 telemetry AES-256-GCM", hashlib.sha256).digest()
    iv = os.urandom(12)
    ct_and_tag = AESGCM(enc_key).encrypt(
        iv, plain.encode("utf-8"), context.encode("ascii")
    )
    return base64.b64encode(iv + ct_and_tag).decode("ascii")


def update_hardware_timers():
    global motion, light
    now = time.monotonic()
    if motion and now >= motion_until:
        motion = False
    if light and (now - light_since >= 10.0):
        light = False


class ESP32Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Silencia logs HTTP crudos para mostrar solo la salida del Monitor Serial ESP32
        pass

    def reject(self, status: int, reason: str):
        print(f"seguridad RECHAZADO {reason}", flush=True)
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(reason.encode("utf-8"))

    def send_frame(self, sealed: str):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(sealed.encode("ascii"))

    def do_GET(self):
        global last_counter, light, light_since
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query, keep_blank_values=True)

        if any(len(v) != 1 or not v[0].isascii() for v in params.values()):
            self.reject(400, "parametros invalidos")
            return

        with lock:
            update_hardware_timers()

            if parsed.path in ("/status", "/lectura"):
                nonce = params.get("nonce", [""])[0]
                role = params.get("rol", [""])[0]
                sig = params.get("sig", [""])[0]

                if len(params) != 3 or not re.fullmatch(r"[0-9a-fA-F]{32}", nonce) or role not in ("admin", "operador"):
                    self.reject(400, "lectura invalida")
                    return

                key = ADMIN_KEY if role == "admin" else MONITOR_KEY
                context = f"STATUS;{nonce};{role}"
                if not hmac.compare_digest(sign_hmac(key, context), sig):
                    self.reject(401, "firma invalida")
                    return

                status_plain = (
                    f"STATUS;{BOOT_ID};{last_counter};"
                    f"{'1' if motion else '0'};{'1' if light else '0'};{motion_events}"
                )
                self.send_frame(seal_frame(key, context, status_plain))
                return

            if parsed.path == "/cmd":
                action = params.get("accion", [""])[0]
                number = params.get("n", [""])[0]
                boot = params.get("boot", [""])[0]
                sig = params.get("sig", [""])[0]

                if (
                    len(params) != 4
                    or action not in ("PING", "LUZ_ON", "LUZ_OFF")
                    or len(number) > 18 or not number.isdigit()
                    or number.startswith("0")
                    or len(boot) != 32
                ):
                    self.reject(400, "comando invalido")
                    return

                counter = int(number)
                context = f"CMD;{action};{number};{boot};admin"
                if not hmac.compare_digest(sign_hmac(ADMIN_KEY, context), sig):
                    self.reject(401, "firma invalida")
                    return

                if boot != BOOT_ID or counter <= last_counter:
                    self.reject(409, "repeticion o sesion anterior")
                    return

                sealed = seal_frame(ADMIN_KEY, context, f"ACK;{action};{number};OK")
                last_counter = counter
                if action == "LUZ_ON":
                    light = True
                    light_since = time.monotonic()
                elif action == "LUZ_OFF":
                    light = False

                print(f"cmd OK {action}", flush=True)
                self.send_frame(sealed)
                return

            self.send_response(404)
            self.end_headers()


def pir_keyboard_trigger():
    global motion, motion_events, motion_until
    while True:
        input()
        with lock:
            motion = True
            motion_events += 1
            motion_until = time.monotonic() + 8.0
            print("PIR movimiento", flush=True)


if __name__ == "__main__":
    ADMIN_KEY = read_key("admin")
    MONITOR_KEY = read_key("operador")
    if ADMIN_KEY == MONITOR_KEY:
        sys.exit("Usa claves distintas para cada rol.")
    HOST = "192.168.4.11"
    PORT = 80
    try:
        server = ThreadingHTTPServer((HOST, PORT), ESP32Handler)
    except OSError as e:
        print(f"\n[ERROR] No se pudo abrir {HOST}:{PORT} -> {e}")
        print("Verifica la IP del equipo y el puerto.")
        sys.exit(1)

    threading.Thread(target=pir_keyboard_trigger, daemon=True).start()
    print("=== MONITOR SERIAL ESP32 (115200 baudios) ===", flush=True)
    print(f"http listening on 80 IP {HOST}", flush=True)
    print("(Presiona ENTER en esta consola cuando quieras simular movimiento en el PIR)\n", flush=True)
    server.serve_forever()