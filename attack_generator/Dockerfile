FROM python:3.11-slim

RUN apt-get update && apt-get install -y \
    can-utils \
    iproute2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
COPY ../common ./common

# Default: keep container running for interactive attack execution
CMD ["tail", "-f", "/dev/null"]
