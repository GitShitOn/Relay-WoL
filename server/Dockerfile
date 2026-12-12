FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    TZ=Europe/Rome \
    DATA_FILE=/data/state.json

RUN useradd --create-home --uid 1000 relay \
    && mkdir /data && chown relay:relay /data

WORKDIR /app
COPY app.py .

USER relay
EXPOSE 8080 8081
VOLUME ["/data"]

HEALTHCHECK --interval=60s --timeout=5s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=3)"

CMD ["python", "app.py"]
