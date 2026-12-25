# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

FROM python:3.13-slim
RUN pip install --no-cache-dir fido2==2.0.0
COPY --chmod=0644 check.py /
USER 1000:1000
ENTRYPOINT ["python", "/check.py"]
