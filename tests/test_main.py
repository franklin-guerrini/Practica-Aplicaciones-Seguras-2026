from fastapi.testclient import TestClient

from app.main import app
from app.muestras import codigo_de_demostracion, huella_de_ficha_ficticia

client = TestClient(app)


def test_list_modules():
    response = client.get("/modulos")
    assert response.status_code == 200
    assert [module["id"] for module in response.json()] == [1, 2, 3, 4, 5]


def test_get_module_matches_catalog():
    response = client.get("/modulos/1")
    assert response.status_code == 200
    assert response.json() == client.get("/modulos").json()[0]


def test_missing_module():
    assert client.get("/modulos/99").status_code == 404


def test_invalid_module_id():
    assert client.get("/modulos/abc").status_code == 422


def test_offline_samples():
    assert len(huella_de_ficha_ficticia()) == 32
    assert 100000 <= codigo_de_demostracion() <= 999999


def test_portada_muestra_catalogo_y_version(monkeypatch):
    monkeypatch.setenv("APP_VERSION", "abc1234def567890")
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "Catálogo de módulos" in response.text
    assert "Monitoreo y respuesta a incidentes" in response.text
    assert "abc1234def56" in response.text


def test_portada_escapa_html():
    from app.portada import render_portada

    html = render_portada([{"id": 1, "nombre": "<script>alert(1)</script>"}])
    assert "<script>" not in html and "&lt;script&gt;" in html


def test_health():
    assert client.get("/health").json() == {"status": "ok"}
    assert client.head("/health").status_code == 200
    assert client.head("/").status_code == 200


def test_cabeceras_de_seguridad():
    headers = client.get("/modulos").headers
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in headers["content-security-policy"]
    assert "unsafe-inline" not in headers["content-security-policy"]
    assert "cdn.jsdelivr.net" in client.get("/docs").headers["content-security-policy"]


def test_estilos_estaticos():
    response = client.get("/static/estilos.css")
    assert response.status_code == 200 and "text/css" in response.headers["content-type"]


def test_busqueda_parametrizada():
    nombres = [m["nombre"] for m in client.get("/modulos", params={"buscar": "seguro"}).json()]
    assert nombres == ["Despliegue seguro: CI/CD"]
    assert client.get("/modulos", params={"buscar": "' OR 1=1 --"}).json() == []
    assert client.get("/modulos", params={"buscar": "x"}).status_code == 422
