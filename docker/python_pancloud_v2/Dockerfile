# Last modified: 2026-12-09T16:42:27.481089+00:00

FROM demisto/crypto:1.0.0.15676656

COPY requirements.txt .

RUN apk --update add --no-cache --virtual .build-dependencies python3-dev build-base wget git \
  libffi-dev openssl-dev \
  && pip install --no-cache-dir -r requirements.txt \
  && apk del .build-dependencies
