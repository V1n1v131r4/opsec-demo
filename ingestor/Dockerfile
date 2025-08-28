FROM python:3.11-slim
WORKDIR /ingestor
RUN pip install --no-cache-dir watchdog
COPY ingest.py .
CMD ["python", "/ingestor/ingest.py"]

