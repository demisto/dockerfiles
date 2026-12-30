# Last modified: 2026-12-30T16:37:49.500069+00:00

FROM demisto/btfl-soup:4.15.0.16530856

COPY requirements.txt .

RUN apk --update add --no-cache --virtual .build-dependencies python3-dev build-base wget git \
  && pip install --no-cache-dir -r requirements.txt \
  && apk del .build-dependencies
