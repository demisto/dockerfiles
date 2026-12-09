# Last modified: 2026-12-09T07:08:23.223218+00:00

FROM demisto/btfl-soup:1.0.1.15041367

COPY requirements.txt .

RUN apk add --upgrade --no-cache openssl

# No libxml2/libxslt packages: the lxml wheel statically links its own.
RUN apk --update add --no-cache --virtual .build-dependencies python3-dev build-base wget git \
  g++ gcc \
  && pip install --no-cache-dir -r requirements.txt \
  && apk del .build-dependencies
