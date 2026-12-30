FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p waf-gateway

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/waf-gateway /usr/local/bin/waf-gateway
ENV MALLOC_MMAP_THRESHOLD_=131072 MALLOC_TRIM_THRESHOLD_=131072
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/waf-gateway"]
CMD ["authz", "--listen", "0.0.0.0:8080", "--log-format", "json"]
