FROM python:3.12-slim
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd --system --uid 10001 app
USER app
ARG APP_VERSION=local
ENV APP_VERSION=$APP_VERSION
EXPOSE 8000
# Render agrega un proxy delante: la IP real es la última de X-Forwarded-For (ver app.main.ip_cliente)
ENV PROXY_HOPS=1
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]