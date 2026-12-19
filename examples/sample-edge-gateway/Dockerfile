FROM alpine:latest
USER root
COPY gw-daemon /usr/local/bin/gw-daemon
RUN chmod 777 /etc/gw-config
CMD ["/usr/local/bin/gw-daemon"]
