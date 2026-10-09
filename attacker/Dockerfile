FROM python:3.12-slim

RUN apt-get update && \
    apt-get install -y nmap curl && \
    rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir requests beautifulsoup4

WORKDIR /app

COPY scan.py .

CMD ["python", "scan.py"]