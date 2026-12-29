FROM rust:1.85-slim@sha256:9f841bbe9e7d8e37ceb96ed907265a3a0df7f44e3737d0b100e7907a679acb36 AS build

WORKDIR /app/guard
COPY guard /app/guard
RUN cargo build --release --locked

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
COPY --from=build /app/guard/target/release/smartops-guard /usr/local/bin/smartops-guard
EXPOSE 8010
CMD ["smartops-guard"]

