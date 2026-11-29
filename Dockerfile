FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/murk-seal ./cmd/murk-seal

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.title="murk-seal" \
      org.opencontainers.image.description="Agent-native Layer-7 WebAssembly runtime shields for live web apps and APIs" \
      org.opencontainers.image.source="https://github.com/murk-security/murk-seal" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/murk-seal /usr/local/bin/murk-seal
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/murk-seal"]
CMD ["demo"]
