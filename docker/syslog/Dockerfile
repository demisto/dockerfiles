# Last modified: 2026-12-08T05:55:48.389351+00:00

FROM demisto/python3:3.12.16.15587674

COPY requirements.txt .

RUN apk --update add --no-cache --virtual .build-dependencies python3-dev build-base wget git \
  libffi-dev openssl-dev \
  && pip install --no-cache-dir -r requirements.txt \
  && apk del .build-dependencies
