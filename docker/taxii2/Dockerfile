# Last modified: 2026-12-22T08:39:25.385124+00:00

FROM demisto/yarapy:1.0.0.16159732

COPY requirements.txt .

RUN apt-get update && apt-get install -y --no-install-recommends python3-dev wget git \
  && pip install --no-cache-dir -r requirements.txt \
  && apt-get purge -y --auto-remove python3-dev wget git
