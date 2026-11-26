FROM python:3.12-slim@sha256:b18b261e1b4974b4f321451ad5251ded85abb22c2b8b262da527dda1d031ab30

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install -r /app/requirements.txt

COPY detector/ /app/detector/
COPY scripts/ /app/scripts/
COPY rules/ /app/rules/
COPY tests/fixtures/ /app/tests/fixtures/

# uid 65532 (nonroot) - matches docker-compose.yml; the engine writes no local
# files (state lives in OpenSearch) and only needs read access to /app/rules.
USER 65532:65532

CMD ["python", "-m", "detector.engine"]
