# Last modified: 2026-12-10T16:41:44.729071+00:00

FROM demisto/python3:3.12.16.15725557

COPY requirements.txt .

RUN apk --update add --no-cache --virtual .build-dependencies  python3-dev libxml2-dev libxslt-dev build-base wget git \
  && pip install --no-cache-dir -r requirements.txt \
  && apk del .build-dependencies