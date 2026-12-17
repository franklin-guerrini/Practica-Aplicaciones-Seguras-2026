"""Portada HTML del catálogo: todo el texto se escapa y los estilos salen de /static (CSP estricta)."""

import os
from html import escape


def version_desplegada():
    return os.environ.get("APP_VERSION", "local")[:12]


def render_portada(modulos):
    filas = "\n".join(
        f'      <li><span class="num">{modulo["id"]:02d}</span> {escape(modulo["nombre"])}</li>'
        for modulo in modulos
    )
    return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Aplicaciones Seguras UTP</title>
  <link rel="stylesheet" href="/static/estilos.css">
</head>
<body>
  <main>
    <p class="etiqueta">Universidad Tecnológica de Panamá · Aplicaciones Seguras</p>
    <h1>Catálogo de módulos</h1>
    <p>Desplegado por el pipeline seguro: SAST, secretos, dependencias, Trivy y aprobación.</p>
    <ol>
{filas}
    </ol>
    <p class="version">Versión desplegada: <code>{escape(version_desplegada())}</code></p>
    <p class="enlaces"><a href="/modulos">API JSON</a> · <a href="/health">Salud</a> · <a href="/docs">Documentación</a></p>
  </main>
</body>
</html>
"""
