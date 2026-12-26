# Base image pinned by digest. Dependabot updates the tag and the digest together.
FROM python:3.12.16-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS build
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes --prefix=/install -r requirements.txt

FROM python:3.12.16-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
# pip is not needed at run time, so it is removed. Less software means fewer findings.
RUN pip uninstall --yes pip \
    && useradd --system --uid 10001 --no-create-home app
COPY --from=build /install /usr/local
WORKDIR /app
COPY main.py db.py ./
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"]
CMD ["python", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
