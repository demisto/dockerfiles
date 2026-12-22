# Last modified: 2026-12-21T16:41:36.465182+00:00

FROM demisto/python3:3.12.16.16131418

COPY requirements.txt .

RUN apk add --no-cache libstdc++ \
  && apk --update add --no-cache --virtual .build-dependencies python3-dev build-base wget git \
  && pip install --no-cache-dir -r requirements.txt \
  && apk del .build-dependencies
