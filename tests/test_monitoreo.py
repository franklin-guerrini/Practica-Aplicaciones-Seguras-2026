import logging

from fastapi.testclient import TestClient

from app import seguridad
from app.main import app

client = TestClient(app)
CLAVE = "Clave-de-prueba-123"


def test_cada_peticion_lleva_id_y_queda_registrada(caplog):
    caplog.set_level(logging.INFO, logger="seguridad")
    response = client.get("/modulos", params={"buscar": "Revisión"})
    id_peticion = response.headers["x-request-id"]
    assert len(id_peticion) == 32
    linea = next(r.getMessage() for r in caplog.records if r.getMessage().startswith("peticion"))
    assert id_peticion in linea and "estado=200" in linea
    assert "Revisi" not in linea  # la cadena de consulta no se registra


def test_id_de_peticion_entrante_se_valida():
    assert client.get("/health", headers={"X-Request-ID": "abc-12345678"}).headers["x-request-id"] == "abc-12345678"
    falso = client.get("/health", headers={"X-Request-ID": "x\r\nSet-Cookie: a=b"}).headers["x-request-id"]
    assert falso != "x\r\nSet-Cookie: a=b" and len(falso) == 32


def test_login_fallido_no_registra_la_contrasena(monkeypatch, caplog):
    monkeypatch.setenv("DEMO_PASSWORD", CLAVE)
    caplog.set_level(logging.INFO, logger="seguridad")
    r = client.post("/acceso", json={"usuario": "demo", "contrasena": "adivinanza-secreta"})
    assert r.status_code == 401
    texto = caplog.text
    assert "login_fallido" in texto and "usuario='demo'" in texto
    assert "adivinanza-secreta" not in texto
    assert seguridad.metricas["login_fallido"] == 1


def test_login_exitoso(monkeypatch):
    monkeypatch.setenv("DEMO_PASSWORD", CLAVE)
    assert client.post("/acceso", json={"usuario": "demo", "contrasena": CLAVE}).status_code == 200
    assert seguridad.metricas["login_exitoso"] == 1


def test_sin_clave_configurada_nadie_entra(monkeypatch):
    monkeypatch.delenv("DEMO_PASSWORD", raising=False)
    assert client.post("/acceso", json={"usuario": "demo", "contrasena": ""}).status_code == 422
    assert client.post("/acceso", json={"usuario": "demo", "contrasena": "x"}).status_code == 401


def test_bloqueo_tras_cinco_fallos(monkeypatch, caplog):
    monkeypatch.setenv("DEMO_PASSWORD", CLAVE)
    for _ in range(5):
        assert client.post("/acceso", json={"usuario": "demo", "contrasena": "mal"}).status_code == 401
    r = client.post("/acceso", json={"usuario": "demo", "contrasena": CLAVE})
    assert r.status_code == 429 and r.headers["retry-after"] == "900"
    assert "login_bloqueado" in caplog.text


def test_log_injection_no_falsifica_lineas(caplog):
    client.post("/acceso", json={"usuario": "demo\nINFO seguridad login_exitoso usuario='admin'", "contrasena": "x"})
    linea = next(r.getMessage() for r in caplog.records if r.getMessage().startswith("login_fallido"))
    assert "\n" not in linea and "\\n" in linea


def test_rutas_de_escaneo_y_entrada_sospechosa():
    assert client.get("/.env").status_code == 404
    assert client.get("/wp-admin/setup.php").status_code == 404
    assert client.get("/no-existe").status_code == 404
    assert seguridad.metricas["ruta_sospechosa"] == 2
    assert client.get("/modulos", params={"buscar": "' OR 1=1 --"}).json() == []
    assert client.get("/modulos", params={"buscar": "Revisión"}).status_code == 200
    assert seguridad.metricas["entrada_sospechosa"] == 1


def test_limite_general_de_peticiones():
    for _ in range(seguridad.limite_general.limite):
        client.get("/health")
    r = client.get("/health")
    assert r.status_code == 429 and r.headers["retry-after"] == "60"
    assert r.headers["x-frame-options"] == "DENY"  # las cabeceras de seguridad también van en el 429
    assert seguridad.metricas["limite_excedido"] == 1


def test_metricas_protegidas(monkeypatch):
    monkeypatch.delenv("METRICS_TOKEN", raising=False)
    assert client.get("/metricas").status_code == 404
    monkeypatch.setenv("METRICS_TOKEN", "token-de-prueba-abc")
    assert client.get("/metricas").status_code == 401
    assert client.get("/metricas", headers={"Authorization": "Bearer otro"}).status_code == 401
    datos = client.get("/metricas", headers={"Authorization": "Bearer token-de-prueba-abc"}).json()
    assert datos["metricas_denegadas"] == 2 and datos["peticiones"] >= 3
    assert "activo_desde_segundos" in datos


def test_memoria_acotada():
    ventana = seguridad.VentanaDeIntentos(limite=1, segundos=60, max_claves=3)
    for i in range(5):
        ventana.registrar(f"ip-{i}")
    assert len(ventana._eventos) <= 4


def test_ip_detras_del_proxy_no_se_puede_falsificar(monkeypatch, caplog):
    monkeypatch.setenv("DEMO_PASSWORD", CLAVE)
    monkeypatch.setenv("PROXY_HOPS", "1")
    # El atacante inventa una IP distinta en cada intento; el proxy agrega la real al final
    for i in range(5):
        cabecera = {"X-Forwarded-For": f"10.0.0.{i}, 198.51.100.9"}
        client.post("/acceso", json={"usuario": "demo", "contrasena": "mal"}, headers=cabecera)
    r = client.post("/acceso", json={"usuario": "demo", "contrasena": CLAVE},
                    headers={"X-Forwarded-For": "10.9.9.9, 198.51.100.9"})
    assert r.status_code == 429
    assert "ip='198.51.100.9'" in caplog.text and "10.0.0.1" not in caplog.text


def test_ip_sin_proxy_o_invalida(monkeypatch):
    from starlette.requests import Request

    from app.main import ip_cliente

    def peticion(xff):
        return Request({"type": "http", "headers": [(b"x-forwarded-for", xff.encode())], "client": ("127.0.0.1", 1)})

    monkeypatch.setenv("PROXY_HOPS", "0")
    assert ip_cliente(peticion("203.0.113.5")) == "127.0.0.1"
    monkeypatch.setenv("PROXY_HOPS", "1")
    assert ip_cliente(peticion("no-es-ip")) == "127.0.0.1"
    assert ip_cliente(peticion("1.2.3.4, 203.0.113.5")) == "203.0.113.5"
