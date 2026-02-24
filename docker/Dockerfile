# docker/Dockerfile
# ============ Stage 1: Build C ============
FROM gcc:13 AS c-builder
WORKDIR /build
COPY core-c/ .
RUN mkdir build && cd build && \
    cmake -DCMAKE_BUILD_TYPE=Release .. && \
    cmake --build . && \
    ctest --output-on-failure

# ============ Stage 2: Build Rust ============
FROM rust:1.73 AS rust-builder
WORKDIR /build
COPY core-rust/ .
RUN cargo build --release && cargo test --release

# ============ Stage 3: Python tests ============
FROM python:3.12-slim AS python-tester
WORKDIR /app
COPY reference/ .
RUN pip install -e ".[dev,analysis]" && \
    pytest --tb=short -q

# ============ Stage 4: Runtime ============
FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
    libgcc-s1 && rm -rf /var/lib/apt/lists/*
COPY --from=c-builder /build/build/libnovocipher.so /usr/lib/
COPY --from=rust-builder /build/target/release/novocipher-cli /usr/bin/
ENTRYPOINT ["novocipher-cli"]