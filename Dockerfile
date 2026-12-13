FROM python:3.12-slim-bookworm

# Microsoft ODBC Driver 18 so pyodbc can talk to SQL Server
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends curl gnupg ca-certificates unixodbc \
 && curl -fsSL https://packages.microsoft.com/keys/microsoft.asc | gpg --dearmor -o /usr/share/keyrings/microsoft.gpg \
 && echo "deb [arch=amd64 signed-by=/usr/share/keyrings/microsoft.gpg] https://packages.microsoft.com/debian/12/prod bookworm main" \
      > /etc/apt/sources.list.d/mssql-release.list \
 && apt-get update && ACCEPT_EULA=Y apt-get install -y --no-install-recommends msodbcsql18 \
 && apt-get purge -y curl gnupg && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    CIPHERVAULT_DB=sqlite:////data/ciphervault.db

WORKDIR /app
COPY requirements.txt ./
# pip is only needed at build time. Removing it shrinks the attack surface and
# drops its vendored copy of setuptools (flagged by Trivy as CVE-2025-47273).
RUN pip install --no-cache-dir -r requirements.txt \
 && python -m pip uninstall -y pip setuptools wheel
COPY ciphervault ./ciphervault

# Unprivileged user; the vault database lives on a volume.
RUN useradd --create-home --uid 10001 vault && mkdir /data && chown vault /data
USER vault
VOLUME /data
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request,sys; \
  sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health').status == 200 else 1)" || exit 1

ENTRYPOINT ["python", "-m", "ciphervault"]
CMD ["--help"]
