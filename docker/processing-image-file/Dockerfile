# Last modified: 2026-12-08T12:38:05.302506+00:00

FROM demisto/python3-deb:3.12.16.15586092

COPY requirements.txt .

RUN apt-get update && apt-get install -y --no-install-recommends gcc python3-dev \
 libjpeg-dev wget libglib2.0-0 libsm6 libxext6 libgl1 libglx-mesa0 libxrender1 libxrender-dev \
  && pip install --no-cache-dir -r requirements.txt && apt-get purge -y --auto-remove \
  gcc python3-dev \
&& rm -rf /var/lib/apt/lists/*
