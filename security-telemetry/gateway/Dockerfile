FROM quay.io/oauth2-proxy/oauth2-proxy:v7.15.6 AS oauth
FROM alpine:3.22
RUN apk add --no-cache ca-certificates
COPY --from=oauth /bin/oauth2-proxy /bin/oauth2-proxy
USER 10001:10001
