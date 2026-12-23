# Base images come from Google's Docker Hub mirror (mirror.gcr.io), the official images, and
# are pinned by digest (the tag is kept for reading); update the digest to take a new build.
# Build the UI, then a static Go binary, then a tiny image that holds only the binary and
# CA certificates. The UI and the binary are built on the build machine's own platform and
# the binary is cross-compiled for each target, so no target is built under emulation.
FROM --platform=$BUILDPLATFORM mirror.gcr.io/library/node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS ui
WORKDIR /src/ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY ui/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM mirror.gcr.io/library/golang:1.27-alpine@sha256:5f45016684b61f62471a0fb44e9f5db16a4583df2cd2897c8e601123415c124d AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=ui /src/ui/dist ./ui/dist
ARG VERSION=dev
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /gatehouse ./cmd/gatehouse
# /data must exist and belong to nonroot, so a fresh named volume is writable.
RUN mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /gatehouse /gatehouse
COPY --from=build --chown=65532:65532 /out/data /data
USER nonroot:nonroot
EXPOSE 8080
VOLUME ["/data"]
ENV GATEHOUSE_CONFIG=/etc/gatehouse/gatehouse.yaml GATEHOUSE_DATA_DIR=/data
ENTRYPOINT ["/gatehouse"]
CMD ["serve"]
