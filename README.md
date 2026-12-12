# Sistema de Seguridad y Monitoreo IoT/OT - Unidad 3

**Integrantes:**
- Gabriel Cabello
- Jesus Miranda
- Erick Garay

**Asignatura:** Programación / Seguridad en Sistemas IoT — INACAP Sede Ñuñoa  
**Profesor:** Juan Pablo Díaz Saba

## Resumen Técnico
- **Control de Acceso (RBAC):** Perfiles `admin` (control completo) y `operador` (solo lectura), con bloqueo temporal de 30 segundos ante intentos fallidos.
- **Confidencialidad e Integridad:** Cifrado autenticado `AES-256-GCM` (IV de 12 bytes, tag de 128 bits) y firmas `HMAC-SHA256` por petición con `nonce` y contador anti-replay (`HTTP 401` ante firma alterada y `HTTP 409` ante repetición de comandos).
- **Comunicación Bidireccional y Estabilidad:** Lectura cifrada de sensor PIR, activación temporizada de actuador de luz con confirmación `ACK`, medición de latencia en `ms` y reconexión automática.

## Video Demostrativo
- Ver demostración completa en tiempo real: [`2026-12-11 17-14-11.mp4`](<2026-12-11 17-14-11.mp4>)

## Evidencias de Verificación (Rúbrica 3.1.1.1 – 3.1.4.12)
1. **Bloqueo Anti-Fuerza Bruta (30 s):**
   ![Bloqueo 30s](<Bloquedo 30 segundos..png>)
2. **Control de Acceso por Rol (`operador` solo lectura):**
   ![Rol Operador](<Evidencia %232.png>)
3. **Lectura Cifrada del Sensor PIR:**
   ![Lectura PIR](<Evidencia %233.png>)
4. **Actuación Remota (`LUZ_ON` / `200 ACK`) y Monitor Serial:**
   ![Luz App](Evi4.png)
   ![Luz Serial](Evi4.1.png)
5. **Rechazo de Firma Alterada (`401`) y Repetición (`409`):**
   ![Rechazo 401 App](Evi5.png)
   ![Rechazo 401 Serial](Evi5.1.png)
   ![Rechazo 409 App](evidencia.jpeg)
   ![Rechazo 409 Serial](Evidencias.jpeg)
6. **Estabilidad Bidireccional (Corte y Recuperación):**
   ![Corte](Eva6.png)
   ![Reconexion](volvio.png)
## Simulador Python para la demo

Como alternativa al ESP32, usa un equipo de laboratorio con la IP 192.168.4.11 asignada y el puerto TCP 80 libre. Android debe poder alcanzar esa IP. Ejecuta desde la raíz con Python 3.12.

    python -m pip install cryptography==51.0.1
    python esp32_simulador.py

Genera dos claves nuevas ejecutando dos veces «openssl rand -hex 32». Introduce primero la de admin y luego la de operador en la consola. En Android usa la clave del rol correspondiente. Las contraseñas del login se definen aparte en la app. Pulsa Enter para simular ocho segundos de movimiento. Para probar la reconexión, detén el proceso con Ctrl+C y reinícialo con las mismas claves. El simulador reinicia su contador y su identificador de arranque.

Ejecuta «python prueba_simulador.py» para comprobar el protocolo en localhost sin configurar la IP del laboratorio. Las pruebas usan claves temporales.

## Aplicación y firmware

Aplicación Android y firmware ESP32 para monitorear un PIR y controlar una luz por Wi-Fi. La simulación usa HTTP con autenticación y cifrado de mensajes a nivel de aplicación. Android abre la conexión al nodo, solicita lecturas y procesa las confirmaciones del ESP32 por el mismo enlace. El monitor UART del ESP32 a 115200 baudios registra las decisiones del firmware para Hertzbench.

## Preparar la demostración

1. Instala el SDK de Android 37. La app requiere Android 8.0 (API 26) o superior. Compila con `./gradlew :app:assembleDebug :app:testDebugUnitTest` (en Windows, `gradlew.bat`). El APK nuevo queda en `app/build/outputs/apk/debug/app-debug.apk`.
2. Copia `firmware/secrets.example.h` a `firmware/secrets.h`. Genera **dos claves aleatorias independientes** con `openssl rand -hex 32` y asigna los valores a `IOT_ADMIN_KEY` e `IOT_MONITOR_KEY`. Mantén ese archivo fuera del repositorio. Hertzbench usa SSID `Espressif` y canal 5. Si se usa hardware real, adapta el Wi-Fi y autoriza explícitamente la IP del nodo en `network_security_config.xml`.
3. El sketch de referencia usa PIR en GPIO 27 y luz activa en alto en GPIO 2. Ajusta `PIR_PIN` y `LIGHT_PIN` al diagrama de la Unidad 1 cuando esté disponible. La salida se inicia apagada y se apaga tras 10 segundos o al perder Wi-Fi. En emulación, activa la entrada GPIO del PIR si tu montaje la expone.
4. En Linux con KVM, un AVD `pixel8` y Hertzbench, ejecuta desde la instalación de Hertzbench `deno task hertzbench run /ruta/al/proyecto/eva6.yaml`. El escenario abre el login en un emulador sin ventana. Usa la vista del dispositivo si tu IDE permite adjuntarla o abre scrcpy en otra terminal con el serial que muestra adb devices (normalmente emulator-5584). Completa los comandos antes del segundo 200. El escenario aleja el Android al segundo 240 y lo acerca al segundo 275 para medir pérdida y recuperación. La URL inicial es `http://192.168.4.11/`. Contrástala con la IP anunciada en el serial del nodo.
5. En el primer arranque, pulsa **Ingresar** y define contraseñas distintas para `admin` y `operador`. Después ingresa como `admin`, escribe la clave IoT de administración y pulsa **Conectar al ESP32**. Con Android 17 concede el permiso de red local. Tras la primera lectura, pulsa **Encender luz**, **Probar enlace**, **Probar rechazo de firma** y **Probar rechazo de repetición**. Registra el monitor serial, la salida de Hertzbench y el video solicitado por la guía. Empieza la grabación después de ingresar las contraseñas y la clave. El APK de depuración permite mostrar la pantalla del emulador. La versión de distribución bloquea las capturas.

## Protocolo y autorización

| Operación | Solicitud canónica HMAC-SHA256 | Respuesta autenticada |
| --- | --- | --- |
| `GET /status` o `GET /lectura` | `STATUS;nonce;rol` | `STATUS;boot;contador;pir;luz;eventos` |
| `GET /cmd` | `CMD;accion;contador;boot;admin` | `ACK;accion;contador;OK` |

- La firma usa la clave de 32 bytes del rol y se codifica en hex minúscula. Las lecturas usan un desafío aleatorio de 16 bytes. El ESP32 verifica la firma y el formato antes de cambiar la salida. El identificador aleatorio de arranque y el contador creciente previenen que vuelva a aceptar un comando ya procesado, incluso después de reiniciar. Dos administradores simultáneos pueden recibir un conflicto 409 y deben comprobar el estado antes de repetir una orden.
- Las respuestas exitosas usan AES-256-GCM con IV aleatorio de 12 bytes, etiqueta de 16 bytes y la solicitud canónica como datos autenticados adicionales. El cuerpo es Base64 de `IV || cifrado || etiqueta`. La clave AES se obtiene por HMAC de la etiqueta fija `U3 telemetry AES-256-GCM` con la clave del rol. HTTP deja visibles los metadatos y el nombre de la acción. Nunca se envían contraseñas ni nombres personales.
- `operador` solo monitorea y su clave de lectura no autoriza órdenes. `admin` puede consultar y controlar. SQLite conserva verificadores PBKDF2-HMAC-SHA256 con 600.000 iteraciones y sal aleatoria individual, con un bloqueo de 30 segundos tras tres fallos. La actualización invalida las cuentas de demostración de Unidad 2. La clave IoT se mantiene en memoria durante la sesión y se vuelve a introducir al recrear la pantalla.
- Android consulta cada 2 segundos en primer plano, con espera progresiva de hasta 16 segundos ante fallos. Muestra latencia y totales sin reenviar órdenes automáticamente. Conserva el último estado confirmado en su almacenamiento privado y lo replica cifrado con AES-GCM en su directorio externo específico cuando está disponible. La clave de esa copia permanece en Android Keystore. El nodo conserva en RAM estado y conteo acumulado de activaciones durante su arranque, que Android vuelve a leer tras reconectar. El alcance del almacenamiento es el último estado y el conteo, sin historial completo ni sincronización a un servidor.
- El diseño aplica controles técnicos de acceso, autenticación, criptografía y minimización coherentes con [ISO/IEC 27002:2022](https://www.iso.org/standard/75652.html) y [ISO/IEC 27400:2022](https://www.iso.org/standard/44373.html). La comprobación de la rúbrica debe respaldarse con evidencia de ejecución.

## Verificación previa del proyecto original

- Gradle generó el APK de depuración y pasó las tres pruebas JVM. Dos comprueban la lectura autenticada y el rechazo cuando la respuesta pertenece a otro desafío.
- El sketch compiló para ESP32 clásico con Arduino-ESP32 4.0.0 y 2.0.17, usando una copia de compilación del archivo de ejemplo de claves.
- La CLI de Hertzbench validó los dos nodos y la duración de 310 segundos. La ejecución integral, el video, la respuesta emulada del PIR y la medición de reconexión requieren el entorno del escenario.

## Pruebas pendientes en Hertzbench

| Criterio | Prueba y resultado esperado | Evidencia integral |
| --- | --- | --- |
| 3.1.1.1–3 | Comando válido con ACK autenticado, firma inválida 401, PING repetido 409 | Pendiente en Hertzbench |
| 3.1.2.4–6 | Encender/apagar GPIO, observar estado y activar el PIR | Pendiente en Hertzbench |
| 3.1.3.7–8 | Verificar `cmd OK` en ESP32 y lectura/ACK en Android | Pendiente en Hertzbench |
| 3.1.3.9 | Interrumpir Wi-Fi y restaurarlo, registrar latencia, fallos y recuperación | Pendiente en Hertzbench |
| 3.1.4.10–12 | Entrar como operador y verificar solo lectura, probar bloqueo y revisar que los registros omiten secretos | Pendiente en Android/Hertzbench |
