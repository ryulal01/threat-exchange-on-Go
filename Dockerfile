FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/threat-service .

FROM alpine:3.21
RUN addgroup -S app && adduser -S -G app app
WORKDIR /app
COPY --from=build /out/threat-service /app/threat-service
RUN mkdir -p /data && chown app:app /data
USER app
ENV ADDR=:8080 DB_PATH=/data/threats.db
EXPOSE 8080
VOLUME ["/data"]
ENTRYPOINT ["/app/threat-service"]
