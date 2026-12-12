# Build from the repository root, not this directory:
#   docker compose up --build
# This file does not copy source. Secrets stay in .env, which the root .dockerignore excludes.
FROM python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1
WORKDIR /app
CMD ["python", "-c", "raise SystemExit('Build from the repository root: docker compose up --build')"]
