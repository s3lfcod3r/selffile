# --- Bau-Stufe: Abhaengigkeiten installieren --------------------------------
# Chainguard/Wolfi: taeglich neu gebaut, Python + OpenSSL immer aktuell,
# in der Regel ohne bekannte Sicherheitsluecken. Bau-Stufe mit pip/Shell.
# Basis per Digest festgenagelt (Stand 29.12.2026, Trivy: 0 Luecken). Zum
# Aktualisieren neuen Digest eintragen, dann Trivy-Scan.
FROM cgr.dev/chainguard/python:latest-dev@sha256:29ce7a930c6f99ee8802abd5276cbf3e022c1e6f92990003b8c8679bd847decf AS build
USER root
WORKDIR /build
COPY requirements.lock .
# --no-deps: nur exakt die festgelegten Pakete, nichts zieht still etwas nach.
RUN pip install --no-cache-dir --no-compile --only-binary=:all: --no-deps --target /deps -r requirements.lock

# --- Laufzeit: minimal ------------------------------------------------------
# Kein Shell, kein Paketmanager, keine Systemwerkzeuge (mount, login, perl ...):
# nur Python und die noetigsten Bibliotheken. Das nimmt einem Angreifer fast
# alles, womit er nach einem Einbruch weitermachen koennte.
FROM cgr.dev/chainguard/python:latest@sha256:baf79af46c8b71fddeea2daa4a5439d44f2d2e01c6ee4702cee52cca7697ca96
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
