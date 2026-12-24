# Build from the repository root: docker build -f Server/Dockerfile .
FROM swift:6.4.4-noble@sha256:bebbd782deedca01bba833c13bc9c59fdedfe021d6ef297d257e2ea316998a64 AS build
WORKDIR /build
COPY Server/ContainerPackage.swift ./Package.swift
COPY Sources/MacStateProtocol ./Sources/MacStateProtocol
COPY Server/Package.swift Server/Package.resolved ./Server/
COPY Server/Sources ./Server/Sources
COPY Server/Tests ./Server/Tests
ARG TARGETARCH
RUN --mount=type=cache,id=macstate-swift-${TARGETARCH},target=/build/Server/.build,sharing=locked \
    swift build --package-path Server -c release --product MacStateServer --jobs 4 --force-resolved-versions \
    && install -Dm755 /build/Server/.build/release/MacStateServer /output/MacStateServer

FROM swift:6.4.4-noble-slim@sha256:4ac83d10b2403cabf73a006681de0b173b9cb6f9102239649bf7c8203615518f
WORKDIR /app
COPY --from=build --chown=10001:10001 /output/MacStateServer /app/MacStateServer
USER 10001:10001
ENV BIND_HOST=0.0.0.0 PORT=8080 VAPOR_ENV=production
EXPOSE 8080
ENTRYPOINT ["/app/MacStateServer"]
