# API and worker in one container, for hosts that give one free web service
# (Render's free plan). Build from the repository root:
#   docker build -f deploy/render/Dockerfile .
FROM golang:1.24-bookworm AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -trimpath -ldflags="-s -w" -o /out/api ./cmd/agentguard-cloud-api && \
    go build -trimpath -ldflags="-s -w" -o /out/worker ./cmd/agentguard-cloud-worker

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates tini && \
    rm -rf /var/lib/apt/lists/* && useradd -r -u 65532 nonroot
COPY --from=build /out/api /out/worker /usr/local/bin/
COPY deploy/render/start.sh /usr/local/bin/start
USER nonroot
EXPOSE 8080
ENTRYPOINT ["tini", "--", "start"]
