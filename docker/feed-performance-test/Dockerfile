# Last modified: 2026-12-22T08:39:58.330679+00:00
FROM demisto/faker3:1.0.0.16159732 AS build

RUN apk upgrade --no-cache busybox

RUN mkdir -p /perf
COPY script.py /perf

WORKDIR /perf
RUN python -u script.py

FROM demisto/python3:3.12.16.15725557

RUN apk upgrade --no-cache busybox

RUN mkdir -p /perf
WORKDIR /perf
COPY --from=build /perf/ips.csv .
COPY --from=build /perf/domains.csv .
COPY --from=build /perf/hashes.csv .
