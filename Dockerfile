# Two images from one program:
#   docker build -t vaultwarden-mcp .                                    without a browser: small, no shell, may be published
#   docker build -t vaultwarden-mcp-chrome --target with-chrome .        with Chrome, for sign-ins in a private browser. For your own use:
#     Google's terms do not allow handing Chrome on (docs/design.md, section 7). Rebuild it often: that is how Chrome gets its updates.

FROM rust:1.100-slim-trixie@sha256:bdf548b9314415469f081d13981d641e7720fb716ca288af2006993cdf8fd819 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY scripts/licenses.sh scripts/
RUN cargo build --release --locked --package vaultwarden-mcp && scripts/licenses.sh /licenses

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS with-chrome
# The key is checked by its fingerprint: https://www.google.com/linuxrepositories/
RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl gpg; \
    key=/usr/share/keyrings/google.asc; \
    curl -fsSL https://dl.google.com/linux/linux_signing_key.pub -o "$key"; \
    found=$(gpg --show-keys --with-colons "$key" | awk -F: '$1 == "pub" {n++} $1 == "fpr" && !f {f = $10} END {print n, f}'); \
    test "$found" = "1 EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796"; \
    echo "deb [arch=amd64 signed-by=/usr/share/keyrings/google.asc] https://dl.google.com/linux/chrome/deb/ stable main" \
      > /etc/apt/sources.list.d/google-chrome.list; \
    apt-get update; \
    apt-get install -y --no-install-recommends google-chrome-stable tini; \
    apt-get purge -y --auto-remove curl gpg; \
    find / -xdev -perm /6000 -type f -exec chmod a-s {} +; \
    rm -rf /root/.gnupg /var/lib/apt/lists/* /var/log/*
COPY --from=build /src/target/release/vaultwarden-mcp /usr/local/bin/vaultwarden-mcp
COPY --from=build /licenses /usr/share/doc/vaultwarden-mcp/dependencies
COPY LICENSE-APACHE LICENSE-MIT NOTICE /usr/share/doc/vaultwarden-mcp/
# Any other user without root works too. /tmp and /dev/shm must be writable.
USER 1000:1000
ENV HOME=/tmp
# tini buries the processes that a killed browser leaves behind.
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["vaultwarden-mcp", "daemon", "--config", "/etc/vaultwarden-mcp/config.toml"]

# glibc, the public certificate authorities, and nothing that could be run besides our program. It writes no file.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
LABEL org.opencontainers.image.source="https://github.com/duybq86/vaultwarden-mcp" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"
COPY --from=build /src/target/release/vaultwarden-mcp /usr/local/bin/vaultwarden-mcp
COPY --from=build /licenses /usr/share/doc/vaultwarden-mcp/dependencies
COPY LICENSE-APACHE LICENSE-MIT NOTICE /usr/share/doc/vaultwarden-mcp/
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/vaultwarden-mcp"]
CMD ["daemon", "--config", "/etc/vaultwarden-mcp/config.toml"]
