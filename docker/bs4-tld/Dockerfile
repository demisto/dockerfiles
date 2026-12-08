# Last modified: 2026-12-08T06:29:00.859014+00:00

FROM demisto/btfl-soup:1.0.1.15586092

COPY requirements.txt .

RUN apk add --no-cache --upgrade openssl \
  && apk --update add --no-cache --virtual .build-dependencies python3-dev build-base wget git \
  && pip install --no-cache-dir -r requirements.txt \
  && apk del .build-dependencies
