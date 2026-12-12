FROM golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY test/e2e/backend ./test/e2e/backend
RUN CGO_ENABLED=0 go build -o /out/e2e-backend ./test/e2e/backend

FROM gcr.io/distroless/static-debian12@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/e2e-backend /e2e-backend
ENTRYPOINT ["/e2e-backend"]
