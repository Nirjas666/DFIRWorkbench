# DFIRWorkbench web platform + forensic libraries + The Sleuth Kit, in one image.
#   docker build -t dfirworkbench .
#   docker compose up            (see docker-compose.yml)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    DFIR_DATA_DIR=/data DFIR_IMPORT_DIR=/import

# The Sleuth Kit (fls, mmls, fsstat, icat) for the disk.tsk module; nothing else is installed.
RUN apt-get update \
 && apt-get install -y --no-install-recommends sleuthkit \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY dfirworkbench ./dfirworkbench
RUN pip install ".[forensics]"

# Unprivileged user; evidence and the database live on the /data volume.
RUN useradd --create-home --uid 10001 dfir && mkdir -p /data /import && chown dfir:dfir /data /import
USER dfir
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:8000/api/health'); sys.exit(0)"
ENTRYPOINT ["python", "-m", "dfirworkbench"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
