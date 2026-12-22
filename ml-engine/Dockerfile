FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /srv/ml

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --uid 10002 --create-home mluser

COPY app.py .
COPY app.py inference.py ./
COPY models/ ./models/

USER mluser

EXPOSE 8001

HEALTHCHECK --interval=15s --timeout=3s --retries=5 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8001/health')" || exit 1

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8001"]
