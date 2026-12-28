FROM golang:1.26-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/still-server ./cmd/server

FROM gcr.io/distroless/static-debian12:nonroot
ENV STILL_ADDR=":8080"
ENV STILL_METRICS_ADDR=":9090"
COPY --from=builder /out/still-server /still-server
EXPOSE 8080 9090
USER nonroot:nonroot
ENTRYPOINT ["/still-server"]
