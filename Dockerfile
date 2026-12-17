FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 RDD_CONFIG=/app/config.yaml
WORKDIR /app
COPY pyproject.toml ./
COPY rdd/ ./rdd/
COPY deploy.yaml ./config.yaml
RUN pip install --no-cache-dir . && mkdir /state && chown 10001:10001 /state
USER 10001:10001
EXPOSE 8080
CMD ["rdd", "dashboard", "--host", "0.0.0.0"]
