#include <WiFi.h>
#include <WebServer.h>
#include <esp_random.h>
#include <mbedtls/base64.h>
#if __has_include(<mbedtls/gcm.h>)
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#else
#include <psa/crypto.h>
#define IOT_USE_PSA
#endif
#include "secrets.h"

#ifndef PIR_PIN
#define PIR_PIN 27
#endif
#ifndef LIGHT_PIN
#define LIGHT_PIN 2
#endif

WebServer server(80);
uint8_t adminKey[32];
uint8_t monitorKey[32];
String bootId;
uint64_t lastCounter = 0;
uint32_t motionEvents = 0;
uint32_t lightSince = 0;
uint32_t wifiAttempt = 0;
bool motion = false;
bool light = false;
bool listening = false;
bool provisioned = false;

String hex(const uint8_t *bytes, size_t length) {
  const char digits[] = "0123456789abcdef";
  String result;
  result.reserve(length * 2);
  for (size_t i = 0; i < length; i++) {
    result += digits[bytes[i] >> 4];
    result += digits[bytes[i] & 15];
  }
  return result;
}

int nibble(char value) {
  if (value >= '0' && value <= '9') return value - '0';
  if (value >= 'a' && value <= 'f') return value - 'a' + 10;
  return -1;
}

bool decodeHex(const String &value, uint8_t *out, size_t count) {
  if (value.length() != count * 2) return false;
  for (size_t i = 0; i < count; i++) {
    int high = nibble(value[2 * i]);
    int low = nibble(value[2 * i + 1]);
    if (high < 0 || low < 0) return false;
    out[i] = (high << 4) | low;
  }
  return true;
}

bool hmac(const uint8_t *key, const String &value, uint8_t *out) {
#ifdef IOT_USE_PSA
  psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attributes, PSA_KEY_TYPE_HMAC);
  psa_set_key_bits(&attributes, 256);
  psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_MESSAGE);
  psa_set_key_algorithm(&attributes, PSA_ALG_HMAC(PSA_ALG_SHA_256));
  psa_key_id_t handle = 0;
  if (psa_import_key(&attributes, key, 32, &handle) != PSA_SUCCESS) return false;
  size_t length = 0;
  const psa_status_t status = psa_mac_compute(handle, PSA_ALG_HMAC(PSA_ALG_SHA_256),
      reinterpret_cast<const uint8_t *>(value.c_str()), value.length(), out, 32, &length);
  psa_destroy_key(handle);
  return status == PSA_SUCCESS && length == 32;
#else
  return mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, 32,
                         reinterpret_cast<const uint8_t *>(value.c_str()), value.length(), out) == 0;
#endif
}

bool verify(const uint8_t *key, const String &message, const String &signature) {
  uint8_t actual[32], expected[32];
  if (!decodeHex(signature, actual, sizeof(actual)) || !hmac(key, message, expected)) return false;
  volatile uint8_t difference = 0;
  for (size_t i = 0; i < sizeof(actual); i++) difference = difference | (actual[i] ^ expected[i]);
  return difference == 0;
}

String counterText(uint64_t counter) {
  char value[21];
  snprintf(value, sizeof(value), "%llu", static_cast<unsigned long long>(counter));
  return value;
}

void reject(int status, const char *reason) {
  Serial.printf("seguridad RECHAZADO %s\n", reason);
  server.send(status, "text/plain", reason);
}

bool seal(const uint8_t *key, const String &context, const String &plain, String &sealed) {
  uint8_t encryptionKey[32];
  if (plain.length() > 128 || !hmac(key, "U3 telemetry AES-256-GCM", encryptionKey)) return false;
  uint8_t frame[12 + 128 + 16];
  esp_fill_random(frame, 12);
#ifdef IOT_USE_PSA
  psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
  psa_set_key_bits(&attributes, 256);
  psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_ENCRYPT);
  psa_set_key_algorithm(&attributes, PSA_ALG_GCM);
  psa_key_id_t handle = 0;
  if (psa_import_key(&attributes, encryptionKey, sizeof(encryptionKey), &handle) != PSA_SUCCESS) return false;
  size_t written = 0;
  const psa_status_t status = psa_aead_encrypt(handle, PSA_ALG_GCM, frame, 12,
      reinterpret_cast<const uint8_t *>(context.c_str()), context.length(),
      reinterpret_cast<const uint8_t *>(plain.c_str()), plain.length(), frame + 12,
      sizeof(frame) - 12, &written);
  psa_destroy_key(handle);
  if (status != PSA_SUCCESS || written != plain.length() + 16) return false;
#else
  mbedtls_gcm_context gcm;
  mbedtls_gcm_init(&gcm);
  int status = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, encryptionKey, 256);
  if (status == 0) {
    status = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, plain.length(), frame, 12,
        reinterpret_cast<const uint8_t *>(context.c_str()), context.length(),
        reinterpret_cast<const uint8_t *>(plain.c_str()), frame + 12,
        16, frame + 12 + plain.length());
  }
  mbedtls_gcm_free(&gcm);
  if (status != 0) return false;
#endif
  unsigned char encoded[216];
  size_t length;
  if (mbedtls_base64_encode(encoded, sizeof(encoded), &length, frame, 28 + plain.length()) != 0) return false;
  sealed = reinterpret_cast<const char *>(encoded);
  return true;
}

void sendFrame(const String &sealed) {
  server.sendHeader("Cache-Control", "no-store");
  server.send(200, "text/plain", sealed);
}

void setLight(bool enabled) {
  light = enabled;
  lightSince = millis();
  digitalWrite(LIGHT_PIN, enabled ? HIGH : LOW);
}

void handleStatus() {
  const String nonce = server.arg("nonce");
  const String role = server.arg("rol");
  uint8_t parsed[16];
  if (server.args() != 3 || !decodeHex(nonce, parsed, sizeof(parsed)) ||
      (role != "admin" && role != "operador")) {
    reject(400, "lectura invalida");
    return;
  }
  const uint8_t *key = role == "admin" ? adminKey : monitorKey;
  const String context = "STATUS;" + nonce + ";" + role;
  if (!verify(key, context, server.arg("sig"))) {
    reject(401, "firma invalida");
    return;
  }
  const String status = "STATUS;" + bootId + ";" + counterText(lastCounter) +
      ";" + (motion ? "1" : "0") + ";" + (light ? "1" : "0") + ";" + String(motionEvents);
  String sealed;
  if (!seal(key, context, status, sealed)) {
    reject(503, "cifrado no disponible");
    return;
  }
  sendFrame(sealed);
}

void handleCommand() {
  const String action = server.arg("accion");
  const String number = server.arg("n");
  const String boot = server.arg("boot");
  if (server.args() != 4 || (action != "PING" && action != "LUZ_ON" && action != "LUZ_OFF") ||
      number.isEmpty() || number.length() > 18 || boot.length() != 32 || number[0] == '0') {
    reject(400, "comando invalido");
    return;
  }
  uint64_t counter = 0;
  for (size_t i = 0; i < number.length(); i++) {
    if (number[i] < '0' || number[i] > '9') {
      reject(400, "contador invalido");
      return;
    }
    counter = counter * 10 + (number[i] - '0');
  }
  const String context = "CMD;" + action + ";" + number + ";" + boot + ";admin";
  if (!verify(adminKey, context, server.arg("sig"))) {
    reject(401, "firma invalida");
    return;
  }
  if (boot != bootId || counter <= lastCounter) {
    reject(409, "repeticion o sesion anterior");
    return;
  }
  String sealed;
  if (!seal(adminKey, context, "ACK;" + action + ";" + number + ";OK", sealed)) {
    reject(503, "cifrado no disponible");
    return;
  }
  lastCounter = counter;
  if (action == "LUZ_ON") setLight(true);
  if (action == "LUZ_OFF") setLight(false);
  Serial.printf("cmd OK %s\n", action.c_str());
  sendFrame(sealed);
}

void setup() {
  Serial.begin(115200);
  pinMode(PIR_PIN, INPUT);
  pinMode(LIGHT_PIN, OUTPUT);
  setLight(false);
  if (!decodeHex(IOT_ADMIN_KEY, adminKey, sizeof(adminKey)) ||
      !decodeHex(IOT_MONITOR_KEY, monitorKey, sizeof(monitorKey)) ||
      String(IOT_ADMIN_KEY) == IOT_MONITOR_KEY) {
    Serial.println("Provisione dos claves IoT distintas de 32 bytes");
    return;
  }
#ifdef IOT_USE_PSA
  if (psa_crypto_init() != PSA_SUCCESS) {
    Serial.println("No se pudo inicializar la criptografia");
    return;
  }
#endif
  provisioned = true;
  WiFi.mode(WIFI_STA);
  WiFi.begin(IOT_WIFI_SSID, IOT_WIFI_PASSWORD, IOT_WIFI_CHANNEL);
  server.on("/status", HTTP_GET, handleStatus);
  server.on("/lectura", HTTP_GET, handleStatus);
  server.on("/cmd", HTTP_GET, handleCommand);
}

void loop() {
  if (!provisioned) {
    delay(1000);
    return;
  }
  const bool input = digitalRead(PIR_PIN) == HIGH;
  if (input && !motion) {
    motionEvents++;
    Serial.println("PIR movimiento");
  }
  motion = input;
  if (light && (millis() - lightSince >= 10000 || WiFi.status() != WL_CONNECTED)) {
    setLight(false);
  }

  if (WiFi.status() == WL_CONNECTED) {
    if (!listening) {
      if (bootId.isEmpty()) {
        uint8_t randomBoot[16];
        esp_fill_random(randomBoot, sizeof(randomBoot));
        bootId = hex(randomBoot, sizeof(randomBoot));
      }
      server.begin();
      listening = true;
      Serial.printf("http listening on 80 IP %s\n", WiFi.localIP().toString().c_str());
    }
    server.handleClient();
  } else {
    if (listening) {
      server.stop();
      listening = false;
    }
    if (millis() - wifiAttempt >= 5000) {
      wifiAttempt = millis();
      WiFi.reconnect();
    }
  }
  delay(10);
}
