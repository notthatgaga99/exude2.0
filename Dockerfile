# Build from the repository root: docker compose up --build
# Pins are the multi-arch index digests published for these tags.
FROM python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/exude2.0

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY exude2.0 /app/exude2.0

RUN useradd --create-home --uid 10001 exude \
    && mkdir -p /app/exude2.0/logs \
    && chown -R exude:exude /app
USER exude

WORKDIR /app/exude2.0
EXPOSE 8000

CMD ["uvicorn", "exude.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
