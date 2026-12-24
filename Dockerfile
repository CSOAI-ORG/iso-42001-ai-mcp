FROM python:3.11-slim

WORKDIR /app

ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONPATH=/app/shared:$PYTHONPATH

RUN pip install --no-cache-dir mcp httpx

COPY shared/ ./shared/
COPY iso_42001_ai_mcp ./iso_42001_ai_mcp

EXPOSE 8000

CMD ["python", "-m", "iso_42001_ai_mcp"]
