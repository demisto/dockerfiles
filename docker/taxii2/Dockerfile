# Last modified: 2026-12-29T00:58:17.835354+00:00

FROM demisto/yarapy:1.0.0.16434050

COPY requirements.txt .

RUN apt-get update && apt-get install -y --no-install-recommends python3-dev wget git \
  && pip install --no-cache-dir -r requirements.txt \
  && apt-get purge -y --auto-remove python3-dev wget git
