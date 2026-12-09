# Last modified: 2026-12-09T07:03:39.694179+00:00

FROM demisto/btfl-soup:1.0.1.15041367

RUN apk add --upgrade --no-cache openssl

COPY requirements.txt .

RUN apk --update add --no-cache --virtual .build-dependencies python3-dev build-base wget git \
  && pip install --no-cache-dir -r requirements.txt \
  && apk del .build-dependencies
