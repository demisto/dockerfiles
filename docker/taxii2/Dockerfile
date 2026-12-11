# Last modified: 2026-12-08T20:38:01.227588+00:00

FROM demisto/yarapy:1.0.0.15632996

COPY requirements.txt .

RUN apt-get update && apt-get install -y --no-install-recommends python3-dev wget git \
  && pip install --no-cache-dir -r requirements.txt \
  && apt-get purge -y --auto-remove python3-dev wget git
