# M6-04 (docs/12 §4.5, §4.9 item 6): the external end of the m6_04 cases. On the x86_64
# loop it is the compose network's second container; for the devices the same image runs
# on the LAN Docker engine with its ports published (README.md). No bind mounts: the
# download is made here, at build time.
FROM nginx:1.27-alpine
RUN apk add --no-cache python3 \
 && dd if=/dev/urandom of=/usr/share/nginx/html/100m.bin bs=1M count=100 status=none \
 && rm -f /etc/nginx/conf.d/default.conf
COPY nginx.conf /etc/nginx/conf.d/m6_04.conf
COPY peer.py /peer.py
COPY start.sh /start.sh
EXPOSE 17007/tcp 17007/udp 17009/udp 18080/tcp
HEALTHCHECK --interval=2s --timeout=2s --retries=30 CMD wget -q -O /dev/null http://127.0.0.1:18080/ok || exit 1
CMD ["/bin/sh", "/start.sh"]
