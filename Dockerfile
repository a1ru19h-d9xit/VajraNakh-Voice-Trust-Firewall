FROM python:3.12-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends libsndfile1 && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV APP_HOST=0.0.0.0 APP_PORT=8000 VAJRANAKH_DB_PATH=/data/vajranakh.db MODEL_DIR=/models
VOLUME ["/data", "/models"]
EXPOSE 8000
CMD ["python", "run_local.py"]
