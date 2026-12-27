FROM python:3.12-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 iptables wireguard-tools \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10002 --user-group --no-create-home ztpep

WORKDIR /opt/zt-ot
COPY pep/requirements.txt pep/
RUN pip install --no-cache-dir --root-user-action=ignore -r pep/requirements.txt
COPY pep pep
COPY tls tls
# Every TLS connection agrees its keys post-quantum. This needs the OpenSSL 3.5 of Debian 13.
ENV OPENSSL_CONF=/opt/zt-ot/tls/openssl.cnf ZT_TLS_GROUPS=X25519MLKEM768
RUN chmod 0755 pep/entrypoint.sh pep/iptables.sh

# It starts as root for the firewall and the tunnel. The agent itself does not run as root.
ENTRYPOINT ["/opt/zt-ot/pep/entrypoint.sh"]
