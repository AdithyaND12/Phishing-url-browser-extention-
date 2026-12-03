FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY phishing_checker ./phishing_checker
COPY scripts ./scripts
COPY artifacts/model-v1.0.0.joblib ./artifacts/model-v1.0.0.joblib
RUN mkdir -p /app/data /app/artifacts \
    && useradd --system --uid 10001 --create-home appuser \
    && chown -R appuser:appuser /app

USER appuser
EXPOSE 8000
CMD ["uvicorn", "phishing_checker.api:app", "--host", "0.0.0.0", "--port", "8000"]
