FROM golang:1.27.4-trixie@sha256:430985542100b871e108ccc00e8dcc5eef08ca14ee5825e98ebf563d8ffec4ee AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY test/e2e/backend ./test/e2e/backend
RUN CGO_ENABLED=0 go build -o /out/e2e-backend ./test/e2e/backend

FROM gcr.io/distroless/static-debian12@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/e2e-backend /e2e-backend
ENTRYPOINT ["/e2e-backend"]
