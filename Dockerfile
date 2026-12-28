FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PW_DATA_DIR=/app/data \
    PW_OUTPUT_DIR=/app/outputs

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Seed the database from the bundled snapshot so the dashboard has data
# on first start. A live run (python3 main.py) refreshes it from NVD and CISA.
RUN python3 main.py --demo --no-ai > /dev/null

EXPOSE 8501 5001

CMD ["python3", "-m", "streamlit", "run", "scripts/app.py", \
     "--server.address=0.0.0.0", "--server.port=8501", "--server.headless=true"]
