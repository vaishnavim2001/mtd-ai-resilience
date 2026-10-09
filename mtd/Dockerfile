FROM python:3.12-slim

RUN pip install --no-cache-dir docker

WORKDIR /app

COPY controller.py .

CMD ["python", "-u", "controller.py"]