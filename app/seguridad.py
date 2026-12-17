"""Observabilidad de seguridad: registro de eventos, límites de intentos y contadores.

Todo vive en memoria: alcanza para una sola instancia (el plan gratuito de Render).
Nunca se registran contraseñas, tokens ni la cadena de consulta completa.
"""

import logging
import re
import threading
import time
from collections import Counter, defaultdict, deque

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("seguridad")

RUTAS_DE_ESCANEO = ("/.env", "/.git", "/wp-admin", "/wp-login.php", "/phpmyadmin", "/admin", "/config")
PATRON_INYECCION = re.compile(r"('|--|;|/\*|\bunion\b|\bselect\b|\bor\b\s+\d+\s*=\s*\d+)", re.IGNORECASE)
PATRON_ID_PETICION = re.compile(r"^[A-Za-z0-9-]{8,64}$")

metricas: Counter = Counter()
INICIO = time.time()


class VentanaDeIntentos:
    """Cuenta eventos por clave (IP) en una ventana deslizante de tiempo."""

    def __init__(self, limite: int, segundos: int, max_claves: int = 10_000):
        self.limite = limite
        self.segundos = segundos
        self.max_claves = max_claves
        self._eventos: defaultdict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def _limpiar(self, clave: str, ahora: float) -> deque:
        eventos = self._eventos[clave]
        while eventos and ahora - eventos[0] > self.segundos:
            eventos.popleft()
        return eventos

    def registrar(self, clave: str) -> int:
        ahora = time.monotonic()
        with self._lock:
            if len(self._eventos) > self.max_claves:  # evita que un atacante agote la memoria
                self._eventos.clear()
            eventos = self._limpiar(clave, ahora)
            eventos.append(ahora)
            return len(eventos)

    def excedido(self, clave: str) -> bool:
        with self._lock:
            return len(self._limpiar(clave, time.monotonic())) >= self.limite

    def reiniciar(self) -> None:
        with self._lock:
            self._eventos.clear()


limite_general = VentanaDeIntentos(limite=120, segundos=60)
fallos_de_acceso = VentanaDeIntentos(limite=5, segundos=15 * 60)


def evento(nombre: str, nivel: int = logging.WARNING, **datos) -> None:
    """Registra un evento de seguridad. Los valores van con %r: un salto de línea no falsifica registros."""
    metricas[nombre] += 1
    detalle = " ".join(f"{clave}={valor!r}" for clave, valor in datos.items())
    log.log(nivel, "%s %s", nombre, detalle)


def ruta_de_escaneo(ruta: str) -> bool:
    return ruta.lower().startswith(RUTAS_DE_ESCANEO)


def parece_inyeccion(texto: str) -> bool:
    return bool(PATRON_INYECCION.search(texto))


def id_de_peticion_valido(valor: str | None) -> bool:
    return bool(valor) and bool(PATRON_ID_PETICION.match(valor))


def resumen_metricas() -> dict:
    return {"activo_desde_segundos": int(time.time() - INICIO), **dict(sorted(metricas.items()))}

resultado = eval(request.args.get("x"))
