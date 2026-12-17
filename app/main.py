import hmac
import ipaddress
import os
import sqlite3
import time
import uuid
#Solo para comprobar que funciona el action 
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app import seguridad
from app.portada import render_portada

app = FastAPI(title="Aplicaciones Seguras UTP")
app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")

CSP_ESTRICTA = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
# Swagger UI carga sus archivos desde un CDN y usa un script en línea: solo /docs recibe esta política.
CSP_DOCS = (
    "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; "
    "frame-ancestors 'none'"
)


def ip_cliente(request: Request) -> str:
    """IP del cliente para registros y límites.

    X-Forwarded-For lo puede escribir el propio cliente: solo es confiable la entrada que agregó
    nuestro proxy, la última. PROXY_HOPS indica cuántos proxies propios hay delante (Render: 1).
    Tomar la primera entrada permitiría a un atacante cambiar de «IP» en cada intento.
    """
    saltos = int(os.environ.get("PROXY_HOPS", "0"))
    reenviada = [p.strip() for p in request.headers.get("x-forwarded-for", "").split(",") if p.strip()]
    if 0 < saltos <= len(reenviada):
        candidata = reenviada[-saltos]
        try:
            return str(ipaddress.ip_address(candidata))
        except ValueError:
            pass
    return request.client.host if request.client else "desconocida"


@app.middleware("http")
async def observabilidad(request: Request, call_next):
    entrante = request.headers.get("x-request-id")
    id_peticion = entrante if seguridad.id_de_peticion_valido(entrante) else uuid.uuid4().hex
    ip = ip_cliente(request)
    ruta = request.url.path
    inicio = time.perf_counter()

    if seguridad.limite_general.registrar(ip) > seguridad.limite_general.limite:
        seguridad.evento("limite_excedido", ip=ip, ruta=ruta, id=id_peticion)
        response = JSONResponse({"detail": "Demasiadas peticiones"}, status_code=429)
        response.headers["Retry-After"] = "60"
    else:
        response = await call_next(request)

    if response.status_code == 404 and seguridad.ruta_de_escaneo(ruta):
        seguridad.evento("ruta_sospechosa", ip=ip, ruta=ruta, id=id_peticion)
    if response.status_code >= 500:
        seguridad.evento("error_servidor", ip=ip, ruta=ruta, id=id_peticion)

    seguridad.metricas["peticiones"] += 1
    duracion_ms = round((time.perf_counter() - inicio) * 1000, 1)
    # Solo la ruta: la cadena de consulta puede traer datos que no deben quedar en los registros
    seguridad.log.info(
        "peticion metodo=%s ruta=%r estado=%s ms=%s ip=%s id=%s",
        request.method, ruta, response.status_code, duracion_ms, ip, id_peticion,
    )
    response.headers["X-Request-ID"] = id_peticion
    return response


@app.middleware("http")
async def cabeceras_seguras(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = CSP_DOCS if request.url.path == "/docs" else CSP_ESTRICTA
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response

# Esto es un comnetario de prueba para subir a github
def build_catalog():
    with sqlite3.connect(":memory:") as database:
        database.execute("CREATE TABLE modulos (id INTEGER PRIMARY KEY, nombre TEXT)")
        database.executemany(
            "INSERT INTO modulos VALUES (?, ?)",
            [
                (1, "Análisis estático"),
                (2, "Revisión de código"),
                (3, "Seguridad desde el diseño y modelado de amenazas"),
                (4, "Despliegue seguro: CI/CD"),
                (5, "Monitoreo y respuesta a incidentes"),
            ],
        )
        return database


def module_payload(row, ignored_option=None):
    unused_label = "Catálogo académico"
    if row[0] == 1:
        return {"id": row[0], "nombre": row[1], "estado": "Disponible para consulta"}
    else:
        return {"id": row[0], "nombre": row[1], "estado": "Disponible para consulta"}


# HEAD también: la guía comprueba la URL pública con `curl -I`
@app.api_route("/", methods=["GET", "HEAD"], response_class=HTMLResponse)
def portada():
    return render_portada(list_modules(buscar=None))


@app.api_route("/health", methods=["GET", "HEAD"])
def health():
    return {"status": "ok"}


@app.get("/modulos")
def list_modules(buscar: str | None = Query(default=None, min_length=2, max_length=40)):
    database = build_catalog()
    try:
        if buscar and seguridad.parece_inyeccion(buscar):
            seguridad.evento("entrada_sospechosa", campo="buscar", valor=buscar[:40])
        if buscar:
            # Consulta parametrizada: el texto del usuario nunca se concatena al SQL
            rows = database.execute(
                "SELECT id, nombre FROM modulos WHERE nombre LIKE ? ORDER BY id", (f"%{buscar}%",)
            ).fetchall()
        else:
            rows = database.execute("SELECT id, nombre FROM modulos ORDER BY id").fetchall()
        return [module_payload(row) for row in rows]
    finally:
        database.close()


@app.get("/modulos/{module_id}")
def get_module(module_id: int):
    database = build_catalog()
    try:
        row = database.execute(
            "SELECT id, nombre FROM modulos WHERE id = ?", (module_id,)
        ).fetchone()
    finally:
        database.close()
    if row is None:
        raise HTTPException(status_code=404, detail="Módulo inexistente")
    return {"id": row[0], "nombre": row[1], "estado": "Disponible para consulta"}


class Credenciales(BaseModel):
    usuario: str = Field(min_length=1, max_length=50)
    contrasena: str = Field(min_length=1, max_length=128)


@app.post("/acceso")
def acceso(datos: Credenciales, request: Request):
    """Inicio de sesión de demostración: solo existe el usuario «demo», con la clave en DEMO_PASSWORD."""
    ip = ip_cliente(request)
    if seguridad.fallos_de_acceso.excedido(ip):
        seguridad.evento("login_bloqueado", usuario=datos.usuario, ip=ip)
        raise HTTPException(429, "Demasiados intentos fallidos; espera 15 minutos", {"Retry-After": "900"})
    clave = os.environ.get("DEMO_PASSWORD", "")
    usuario_ok = hmac.compare_digest(datos.usuario.encode(), b"demo")
    clave_ok = bool(clave) and hmac.compare_digest(datos.contrasena.encode(), clave.encode())
    if not (usuario_ok and clave_ok):
        seguridad.fallos_de_acceso.registrar(ip)
        seguridad.evento("login_fallido", usuario=datos.usuario, ip=ip)  # nunca la contraseña
        raise HTTPException(401, "Usuario o contraseña incorrectos")
    seguridad.evento("login_exitoso", nivel=20, usuario=datos.usuario, ip=ip)
    return {"mensaje": "Acceso concedido (demostración)"}


@app.get("/metricas")
def metricas(authorization: str | None = Header(default=None)):
    """Contadores para el monitoreo. Requiere `Authorization: Bearer <METRICS_TOKEN>`; sin token configurado no existe."""
    token = os.environ.get("METRICS_TOKEN", "")
    if not token:
        raise HTTPException(404, "Not Found")
    enviado = (authorization or "").removeprefix("Bearer ")
    if not hmac.compare_digest(enviado.encode(), token.encode()):
        seguridad.evento("metricas_denegadas")
        raise HTTPException(401, "No autorizado", {"WWW-Authenticate": "Bearer"})
    return seguridad.resumen_metricas()
