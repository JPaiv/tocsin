# syntax=docker/dockerfile:1.7

# The runtime image has no shell, thus this stage makes the /data directory.
# python:3.13-slim
FROM python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS build
RUN mkdir /data

# gcr.io/distroless/python3-debian13:nonroot (Python 3.13)
# The image has Python and its libraries, and no shell or package manager.
FROM gcr.io/distroless/python3-debian13@sha256:ea9e345788506e3b546f48ac256f461ab4c98bd08360878ae27fb1ec500304f0

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY tocsin ./tocsin
COPY config.toml ./config.toml

# /data holds history.json. Mount storage there that stays between runs.
COPY --from=build --chown=65532:65532 /data /data
VOLUME /data
USER 65532:65532

ENTRYPOINT ["/usr/bin/python3", "-m", "tocsin"]
CMD ["--config", "/app/config.toml", "--history", "/data/history.json"]
