# Builds one AgentGuard Cloud Go service. Pick it with --build-arg CMD:
#   agentguard-cloud-api, agentguard-cloud-worker or (development only)
#   agentguard-cloud-mockgithub.
# Build from the repository root: docker build -f cloud/Dockerfile .
FROM golang:1.24-bookworm AS build
ARG CMD=agentguard-cloud-api
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -trimpath -ldflags="-s -w" -o /out/service ./cmd/${CMD}

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/service /usr/local/bin/service
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/service"]
