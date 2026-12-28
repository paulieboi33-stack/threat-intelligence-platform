FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PW_DATA_DIR=/app/data \
    PW_OUTPUT_DIR=/app/outputs

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Seed the database from the bundled snapshot so the web app has data
# on first start. A live run (python3 main.py) refreshes it from NVD and CISA.
RUN python3 main.py --demo --no-ai > /dev/null

EXPOSE 5001

ENV PW_API_HOST=0.0.0.0
CMD ["python3", "api.py"]
