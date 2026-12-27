# Everything in the lab that is not part of the system itself: the one-time setup, the
# simulated PLCs and the simulated tablets.
FROM python:3.12-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 wireguard-tools \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/zt-ot
COPY pdp/requirements.txt pdp/
RUN pip install --no-cache-dir --root-user-action=ignore -r pdp/requirements.txt
COPY pdp pdp
COPY lab lab
COPY ids ids
COPY tls tls
# Every TLS connection agrees its keys post-quantum. This needs the OpenSSL 3.5 of Debian 13.
ENV OPENSSL_CONF=/opt/zt-ot/tls/openssl.cnf ZT_TLS_GROUPS=X25519MLKEM768
RUN printf '#!/bin/sh\ncd /opt/zt-ot && exec python -m lab.tablet "$@"\n' > /usr/local/bin/tablet \
    && chmod 0755 /usr/local/bin/tablet
