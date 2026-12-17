import pytest

from app import seguridad


@pytest.fixture(autouse=True)
def estado_limpio():
    seguridad.limite_general.reiniciar()
    seguridad.fallos_de_acceso.reiniciar()
    seguridad.metricas.clear()
    yield
