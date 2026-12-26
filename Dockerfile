FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd -r grc && mkdir -p out && chown grc out
USER grc
CMD ["uvicorn", "grc.api:app", "--host", "0.0.0.0", "--port", "8419"]
