FROM python:3.14-alpine
WORKDIR /app
COPY counter_worker counter_worker
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
CMD ["python", "-m", "counter_worker"]
