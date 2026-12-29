# PLANTED: trivy-config (no USER line, so the container runs as root)
# PLANTED: trivy-image (old base image, not pinned by digest)
FROM python:3.12.0-slim-bookworm
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py db.py ./
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
