FROM rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock ./

# Cache dependencies separately, then remove the placeholder binary and its fingerprints.
RUN mkdir src \
    && printf 'fn main() {}\n' > src/main.rs \
    && cargo build --release --locked --bin pocket-shield \
    && cargo clean --release --locked --package pocket-shield

COPY src ./src
RUN cargo build --release --locked --bin pocket-shield

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd

COPY --from=builder /app/target/release/pocket-shield /pocket-shield
COPY config.example.toml /config.toml

ENV POCKET_SHIELD_CONFIG=/config.toml
EXPOSE 8080
USER nonroot:nonroot

ENTRYPOINT ["/pocket-shield"]
