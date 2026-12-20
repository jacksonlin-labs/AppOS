FROM alpine:3
ARG APPOS_IMAGE_ID=aosp34-arm64-r04
COPY . /appos/
RUN [ ! -d /appos/systems ] || mv /appos/systems /systems
# Where an APEX symlink leads out of its payload: m2_04_links needs the host to answer.
RUN mkdir -p /system/lib64 && echo libbase > /system/lib64/libbase.so
# A real program in the image's tree for m2_05: this container's busybox and its loader,
# as a store would hold them. fixture.py cannot: it runs where these do not exist.
RUN set -e; store="/systems/${APPOS_IMAGE_ID}/store-1"; \
    add() { h=$(sha256sum "$1" | cut -d' ' -f1); s=$(stat -Lc %s "$1"); \
            mkdir -p "$store/blobs/${h%${h#??}}"; cp -L "$1" "$store/blobs/${h%${h#??}}/$h"; \
            printf '{"p":"%s","t":"f","m":%s,"u":0,"g":2000,"s":%s,"h":"%s","x":{%s},"o":"system"}\n' "$2" "${3:-493}" "$s" "$h" "$4" >> "$store/index.jsonl"; }; \
    add /bin/busybox /system/bin/busybox; \
    add /bin/busybox /system/bin/capbox 493 '"security.capability":"AQAAAsAAAAAAAAAAAAAAAAAAAAA="'; \
    add /bin/busybox /system/bin/sebox 493 '"security.selinux":"dTpvYmplY3RfcjpzZWJveF9leGVjOnMwAA=="'; \
    printf '{"p":"/lib","t":"d","m":493,"u":0,"g":0,"s":4096,"x":{},"o":"system"}\n' >> "$store/index.jsonl"; \
    add /lib/ld-musl-x86_64.so.1 /lib/ld-musl-x86_64.so.1
