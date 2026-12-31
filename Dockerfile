# syntax=docker/dockerfile:1
# ShieldWAF 容器镜像：多阶段构建，最终镜像只含一个静态二进制。
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go/go.mod ./
COPY go/ ./
ARG VERSION=2.0.0
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false \
      -ldflags "-s -w -buildid= -X main.Version=${VERSION}" -o /out/shieldwafd .

FROM alpine:3.20
RUN adduser -D -H -u 10001 shieldwaf
COPY --from=build /out/shieldwafd /usr/local/bin/shieldwafd
ENV SHIELDWAF_HOME=/data \
    SHIELDWAF_HTTP_PORT=8080 \
    SHIELDWAF_HTTPS_PORT=8443 \
    SHIELDWAF_ENABLE_HTTPS=0 \
    SHIELDWAF_ADMIN_PORT=8789 \
    SHIELDWAF_VHOST_DIR=/data/vhosts
VOLUME ["/data"]
USER shieldwaf
EXPOSE 8080 8789
ENTRYPOINT ["shieldwafd"]
CMD ["run"]
