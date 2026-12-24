FROM python:3.12-slim

# Print logs immediately and do not write .pyc files
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Application code lives in /app
WORKDIR /app

# Dependencies first: this layer is reused while requirements.txt is unchanged
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Code only: the watchlist is your data, it is mounted at run time (see README)
COPY main.py ./
COPY ransomware_monitor/ ./ransomware_monitor/

# Run as an unprivileged user. /data holds last_checked.json, the watchlist and logs (a volume).
RUN useradd --create-home --uid 10001 appuser \
    && mkdir /data \
    && chown appuser /data
USER appuser
WORKDIR /data

# Secrets are passed at run time (--env-file or -e), never stored in the image
ENTRYPOINT ["python", "/app/main.py"]
CMD ["--help"]
