# Práctica Aplicaciones Seguras 2026

Laboratorio UTP con FastAPI, SQLite en memoria y datos ficticios. Ejecuta la API solo en tu equipo.

Con Python 3.11 o posterior, instala las dependencias en un entorno virtual y ejecuta:

```sh
python -m pip install -r requirements.txt
python -m pytest -q
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Consulta la API en `http://127.0.0.1:8000/docs`.

Escanea la carpeta `app` con la instancia de SonarQube del curso. Registra la regla, la ubicación y una corrección propuesta para cada hallazgo que revises.

## Monitoreo e incidentes

La aplicación registra en la salida estándar (los **Logs** de Render) una línea por petición con su `X-Request-ID`, y eventos de seguridad:

| Evento | Cuándo |
|---|---|
| `login_fallido` / `login_bloqueado` | Credenciales incorrectas en `POST /acceso`; bloqueo tras 5 fallos en 15 min por IP |
| `ruta_sospechosa` | 404 en rutas típicas de escáneres (`/.env`, `/.git`, `/wp-admin`…) |
| `entrada_sospechosa` | Patrones de inyección SQL en `/modulos?buscar=` |
| `limite_excedido` | Más de 120 peticiones por minuto desde una IP |
| `error_servidor` | Respuestas 5xx |

Nunca se registran contraseñas, tokens ni la cadena de consulta.

La IP del cliente sale de la **última** entrada de `X-Forwarded-For` (la que agrega el proxy de Render; `PROXY_HOPS=1` en el `Dockerfile`). Las primeras entradas las escribe el cliente y se pueden falsificar. Compruébalo: compara la `ip=` de tus peticiones en los Logs de Render con tu IP pública.

Variables de entorno (en Render, **Environment**; nunca en el repositorio):

- `DEMO_PASSWORD`: clave del usuario `demo` en `/acceso`. Sin ella, nadie puede entrar.
- `METRICS_TOKEN`: token largo y aleatorio para `GET /metricas` (`Authorization: Bearer …`). Sin él, la ruta no existe. Guárdalo también como secreto `METRICS_TOKEN` del repositorio para el workflow **Monitoreo**.

### Simular un incidente (solo contra tu propio despliegue)

```sh
URL=https://<tu-servicio>.onrender.com
for i in 1 2 3 4 5 6; do
  curl -s -o /dev/null -w "%{http_code}\n" -X POST "$URL/acceso" \
    -H "Content-Type: application/json" -d '{"usuario":"demo","contrasena":"adivina"}'
done
curl -s -o /dev/null -w "%{http_code}\n" "$URL/.env"
curl -s "$URL/modulos?buscar=%27%20OR%201%3D1%20--"
```

Después busca `login_bloqueado`, `ruta_sospechosa` y `entrada_sospechosa` en los Logs de Render y ejecuta **Actions → Monitoreo → Run workflow**: el job `incidentes` debe fallar con los avisos.

