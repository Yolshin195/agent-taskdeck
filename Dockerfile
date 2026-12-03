# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p taskdeck-server

# distroless: без шелла и пакетного менеджера, пользователь nonroot (uid 65532)
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/taskdeck-server /usr/local/bin/taskdeck-server
USER nonroot:nonroot
ENV MCP_BIND=0.0.0.0:8080 RUST_LOG=info
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/taskdeck-server"]
