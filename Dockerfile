FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PW_DATA_DIR=/app/data

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# The app writes its database, businesses and briefs to PW_VAR_DIR.
# Mount a persistent disk there on a host.
ENV PW_VAR_DIR=/app/var
EXPOSE 5001
CMD ["./docker-entrypoint.sh"]
