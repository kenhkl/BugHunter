FROM python:3.12-slim

WORKDIR /app

# System dependencies for psycopg2 and libvirt
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libpq-dev libvirt-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
