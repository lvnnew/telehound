# syntax=docker/dockerfile:1

FROM golang:1.23-alpine AS build
RUN apk add --no-cache git ca-certificates
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=0.0.0
ARG COMMIT=unknown
ARG DATE=unknown
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w \
    -X github.com/lvnnew/telehound/internal/version.Version=${VERSION} \
    -X github.com/lvnnew/telehound/internal/version.Commit=${COMMIT} \
    -X github.com/lvnnew/telehound/internal/version.Date=${DATE}" \
    -o /out/telehound ./cmd/telehound

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/telehound /telehound
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
USER nonroot:nonroot
ENTRYPOINT ["/telehound"]
CMD ["--help"]