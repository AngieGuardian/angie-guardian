# Angie Guardian sidecar — build + minimal runtime image.
# Multi-stage: compile guardiand statically, then copy into a distroless-ish
# base. Built from the repo root: docker build -f deploy/docker/Dockerfile .
# Base images are pinned by digest so a release build is reproducible and
# immune to a re-tagged or poisoned upstream image. To bump: pull the tag,
# read `docker inspect --format '{{index .RepoDigests 0}}' <image>`, and paste
# the new digest here (keep the human-readable tag in the comment).
# golang:1.27.4-trixie
FROM golang@sha256:430985542100b871e108ccc00e8dcc5eef08ca14ee5825e98ebf563d8ffec4ee AS build
# Version string stamped into the binary; the docker-release CI job passes the
# release tag, a local build defaults to "docker".
ARG VERSION=docker
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -ldflags "-X main.version=${VERSION}" -o /out/guardiand ./cmd/guardiand
RUN CGO_ENABLED=0 go build -ldflags "-X main.version=${VERSION}" -o /out/guardianctl ./cmd/guardianctl
# Seed empty writable dirs; the final stage COPYs them with --chown so the
# named volumes mounted over them inherit the nonroot uid (65532) on first
# mount and the unprivileged daemon can write the store data and signing key.
RUN mkdir -p /seed/var/lib/guardian /seed/etc/guardian/keys

# gcr.io/distroless/static-debian12:nonroot
FROM gcr.io/distroless/static-debian12@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
LABEL org.opencontainers.image.source="https://github.com/AngieGuardian/angie-guardian"
LABEL org.opencontainers.image.description="WAF and proof-of-work bot firewall for Angie"
LABEL org.opencontainers.image.licenses="AGPL-3.0-or-later"
COPY --from=build /out/guardiand /usr/local/bin/guardiand
COPY --from=build /out/guardianctl /usr/local/bin/guardianctl
COPY --from=build --chown=65532:65532 /seed/var/lib/guardian /var/lib/guardian
COPY --from=build --chown=65532:65532 /seed/etc/guardian /etc/guardian
# Config is mounted read-only by compose; store + keys are named volumes.
ENTRYPOINT ["/usr/local/bin/guardiand"]
CMD ["-config", "/etc/guardian/guardian.yaml"]
