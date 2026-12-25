# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev libfido2-dev
COPY main.c /
RUN cc -Wall -Werror main.c -lfido2 -o /check
USER 1000:1000
ENTRYPOINT ["/check"]
