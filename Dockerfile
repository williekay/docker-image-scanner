FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --create-home appuser && mkdir -p /data && chown appuser /data
USER appuser
ENV SCANNER_HOST=0.0.0.0 SCANNER_PORT=8080 SCANNER_DATABASE_PATH=/data/docker-image-scanner.db
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')"
CMD ["python", "-m", "docker_image_scanner", "serve"]
