# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3-pyscard libpcsclite1
COPY select_card.py /
ENTRYPOINT ["python3", "/select_card.py"]
