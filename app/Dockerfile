# Base image pinned by digest. Dependabot updates the tag and the digest together.
FROM python:3.12.16-alpine3.25@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc AS build
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes --prefix=/install -r requirements.txt

FROM python:3.12.16-alpine3.25@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc
# "apk upgrade" installs fixes that are newer than the pinned base image.
# pip is not needed at run time, so it is removed. Less software means fewer findings.
RUN apk upgrade --no-cache \
    && pip uninstall --yes pip \
    && adduser -S -D -H -u 10001 app
COPY --from=build /install /usr/local
WORKDIR /app
COPY main.py db.py ./
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"]
CMD ["python", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
