FROM alpine:3
RUN apk add --no-cache e2fsprogs-extra erofs-utils python3 lz4 cpio && mkdir /input
COPY compare.py apex-expected.tsv /oracle/
ENTRYPOINT ["python3", "/oracle/compare.py"]
CMD ["--partitions", "/input/partitions", "--index", "/input/index.jsonl"]
