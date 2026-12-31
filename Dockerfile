FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p waf-gateway

FROM golang:1.26-bookworm AS coraza
WORKDIR /src
COPY coraza/go.mod coraza/go.sum ./
RUN go mod download
COPY coraza .
ENV CGO_ENABLED=0
RUN go vet -tags no_fs_access ./... && go test -tags no_fs_access ./...
RUN go build -tags no_fs_access -trimpath -ldflags "-s -w" -o /waf-coraza .

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/waf-gateway /usr/local/bin/waf-gateway
COPY --from=coraza /waf-coraza /usr/local/bin/waf-coraza
ENV MALLOC_MMAP_THRESHOLD_=131072 MALLOC_TRIM_THRESHOLD_=131072
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/waf-gateway"]
CMD ["authz", "--listen", "0.0.0.0:8080", "--log-format", "json"]
