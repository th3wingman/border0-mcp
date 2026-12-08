FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/border0-mcp .

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/border0-mcp /border0-mcp
USER nonroot:nonroot
EXPOSE 8108
ENTRYPOINT ["/border0-mcp"]
