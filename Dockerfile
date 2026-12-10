# syntax=docker/dockerfile:1.7
# python:3.13-slim
FROM python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY tocsin ./tocsin
COPY config.toml ./config.toml

# /data holds history.json. Mount storage there that stays between runs.
RUN mkdir /data && chown 65532:65532 /data
VOLUME /data
USER 65532:65532

ENTRYPOINT ["python", "-m", "tocsin"]
CMD ["--config", "/app/config.toml", "--history", "/data/history.json"]
