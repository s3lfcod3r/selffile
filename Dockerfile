# --- Bau-Stufe: Abhaengigkeiten installieren --------------------------------
# Chainguard/Wolfi: taeglich neu gebaut, Python + OpenSSL immer aktuell,
# in der Regel ohne bekannte Sicherheitsluecken. Bau-Stufe mit pip/Shell.
# Basis per Digest festgenagelt (Stand 05.12.2026, Trivy: 0 Luecken). Zum
# Aktualisieren neuen Digest eintragen, dann Trivy-Scan.
FROM cgr.dev/chainguard/python:latest-dev@sha256:b00f13b4fa2adacf63ae845c9189b0d124577fb3e00fc90cbe0190bb6bd9f5c3 AS build
USER root
WORKDIR /build
COPY requirements.lock .
# --no-deps: nur exakt die festgelegten Pakete, nichts zieht still etwas nach.
RUN pip install --no-cache-dir --no-compile --only-binary=:all: --no-deps --target /deps -r requirements.lock

# --- Laufzeit: minimal ------------------------------------------------------
# Kein Shell, kein Paketmanager, keine Systemwerkzeuge (mount, login, perl ...):
# nur Python und die noetigsten Bibliotheken. Das nimmt einem Angreifer fast
# alles, womit er nach einem Einbruch weitermachen koennte.
FROM cgr.dev/chainguard/python:latest@sha256:a60f60d6c19d4a9244ad739fbab8927df8f885a7779bfb160f842d7970a7a334
# Startet als root nur, um /data zu uebereignen - danach sofort PUID:PGID.
USER 0

WORKDIR /srv
COPY --from=build /deps /deps
COPY app/ app/

# Hochgeladene Dateien werden beim Empfang auf die Platte gepuffert: nicht in
# den Container, sondern ins Datenverzeichnis.
ENV PYTHONPATH=/deps \
    DATA_DIR=/data \
    TMPDIR=/data/tmp \
    PUBLIC_PORT=8094 \
    ADMIN_PORT=8095 \
    PUID=99 \
    PGID=100 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    MALLOC_ARENA_MAX=2

EXPOSE 8094 8095
VOLUME ["/data"]

HEALTHCHECK --interval=60s --timeout=5s --retries=3 \
  CMD ["python", "-c", "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:'+os.environ['PUBLIC_PORT']+'/_health',timeout=4)"]

# Startet als root, uebereignet /data an PUID:PGID und gibt die Rechte ab,
# BEVOR Anfragen angenommen werden (app/entrypoint.py).
ENTRYPOINT ["python", "-m", "app.entrypoint"]
