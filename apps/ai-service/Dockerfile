FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml ./
COPY tracea_ai ./tracea_ai
RUN pip install --no-cache-dir . && useradd --system --uid 10001 app
USER app
EXPOSE 8000
CMD ["uvicorn", "tracea_ai.app:app", "--host", "0.0.0.0", "--port", "8000"]
