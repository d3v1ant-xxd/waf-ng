FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /srv/waf
COPY requirements.docker.txt .
RUN pip install --no-cache-dir -r requirements.docker.txt

COPY *.py ./
RUN useradd --uid 10001 --create-home waf \
    && mkdir -p /var/log/waf-lab \
    && chown waf:waf /var/log/waf-lab
USER waf

EXPOSE 8001
HEALTHCHECK --interval=15s --timeout=3s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8001/api/')" || exit 1

# --no-proxy-headers: the app resolves the client IP itself from TRUSTED_PROXIES (see netsec.py)
CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8001", "--no-proxy-headers", "--no-server-header"]
