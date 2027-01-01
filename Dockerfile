FROM python:3.12.10-slim-bookworm

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl tzdata ca-certificates openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -m -d /app netcup \
    && mkdir /data \
    && chown netcup:netcup /data

WORKDIR /app
COPY --chown=netcup:netcup start.py README.md ./
COPY --chown=netcup:netcup netcup_tool ./netcup_tool

USER netcup
ENV NETCUPTOOL_HOME=/data \
    NETCUPTOOL_BIND=0.0.0.0 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TZ=Europe/Berlin

VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/healthz',timeout=4)"
CMD ["python", "start.py", "8080", "--no-browser"]
