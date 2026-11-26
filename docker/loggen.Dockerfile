FROM python:3.12-slim@sha256:b18b261e1b4974b4f321451ad5251ded85abb22c2b8b262da527dda1d031ab30

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
COPY scripts/loggen.py /app/loggen.py

# Runs as root because it must create files in the root-owned shared volume
# (sim-logs). It is a demo-only traffic generator - see SECURITY.md.
CMD ["python", "/app/loggen.py"]
