FROM python:3.13-slim
# libpcap is what Scapy uses to capture and filter on Linux
RUN apt-get update && apt-get install -y --no-install-recommends libpcap0.8 tcpdump && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY alembic.ini ./
COPY alembic ./alembic
COPY app ./app
RUN mkdir -p data/models
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn app.main:app --host 0.0.0.0 --port 8000"]
