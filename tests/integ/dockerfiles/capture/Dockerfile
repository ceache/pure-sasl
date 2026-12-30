# In-repo capture image: tshark on Alpine.

FROM alpine:3.20

RUN apk add --no-cache tshark

COPY capture-entrypoint.sh /usr/local/bin/capture-entrypoint.sh
RUN chmod +x /usr/local/bin/capture-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/capture-entrypoint.sh"]
