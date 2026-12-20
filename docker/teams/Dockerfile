# Last modified: 2026-12-20T17:09:40.964348+00:00

FROM demisto/crypto:1.0.0.16085467

COPY requirements.txt .

RUN apk add --no-cache busybox=1.38.0-r13 \
  && apk --update add --no-cache --virtual .build-dependencies python3-dev build-base wget git \
  libffi-dev openssl-dev \
  && pip install --no-cache-dir -r requirements.txt \
  && apk del .build-dependencies
