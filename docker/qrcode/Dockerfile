# Last modified: 2026-12-08T20:38:07.406383+00:00

FROM demisto/opencv:1.0.0.15632996

COPY Pipfile.lock .
COPY Pipfile .

RUN apt-get update && apt-get -t trixie-backports install -y --no-install-recommends \
  gcc \
  python3-dev \
  libzbar0 \
  build-essential \
  && pip install --no-cache-dir pipenv \
  && pipenv install --system --deploy \
  && apt-get purge -y --auto-remove \
    gcc \
    python3-dev \
    build-essential \
  && rm -rf /var/lib/apt/lists/* \
  && pip uninstall -y pipenv
