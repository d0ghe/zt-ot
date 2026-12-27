FROM python:3.12-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 ZT_DB=/var/lib/zt-ot/ztot.db
RUN useradd --system --uid 10001 --user-group --no-create-home ztpdp \
    && install -d -o ztpdp -g ztpdp -m 0700 /var/lib/zt-ot

WORKDIR /opt/zt-ot
COPY pdp/requirements.txt pdp/
RUN pip install --no-cache-dir --root-user-action=ignore -r pdp/requirements.txt
COPY pdp pdp
COPY ui ui
COPY tls tls
# Every TLS connection agrees its keys post-quantum. This needs the OpenSSL 3.5 of Debian 13.
ENV OPENSSL_CONF=/opt/zt-ot/tls/openssl.cnf ZT_TLS_GROUPS=X25519MLKEM768

USER ztpdp
EXPOSE 8443
CMD ["python", "-m", "pdp.main"]
