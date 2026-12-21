# Last modified: 2026-12-21T20:37:32.149509+00:00

FROM demisto/yarapy:1.0.0.16131418

COPY requirements.txt .

RUN apt-get update && apt-get install -y --no-install-recommends python3-dev wget git \
  && pip install --no-cache-dir -r requirements.txt \
  && apt-get purge -y --auto-remove python3-dev wget git
