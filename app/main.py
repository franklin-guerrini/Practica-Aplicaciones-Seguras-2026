import sqlite3
#Solo para comprobar que funciona el action 
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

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
