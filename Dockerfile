# Base images come from Google's Docker Hub mirror (mirror.gcr.io), the official images.
# Build the UI, then a static Go binary, then a tiny image that holds only the binary and
# CA certificates.
FROM mirror.gcr.io/library/node:24-alpine AS ui
WORKDIR /src/ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY ui/ ./
RUN npm run build

FROM mirror.gcr.io/library/golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=ui /src/ui/dist ./ui/dist
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /gatehouse ./cmd/gatehouse
# /data must exist and belong to nonroot, so a fresh named volume is writable.
RUN mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /gatehouse /gatehouse
COPY --from=build --chown=65532:65532 /out/data /data
USER nonroot:nonroot
EXPOSE 8080
VOLUME ["/data"]
ENV GATEHOUSE_CONFIG=/etc/gatehouse/gatehouse.yaml GATEHOUSE_DATA_DIR=/data
ENTRYPOINT ["/gatehouse"]
CMD ["serve"]
