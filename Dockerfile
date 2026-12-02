# The Naisho server image: the API and the OPAQUE library it loads. No client code: the app is bundled into the
# Android package and never served by an instance (brief §3.7).
#
# Base images by digest, so a re-tagged image can't change what is built; the tag before the digest says which
# image it is and is what Dependabot follows.

# rust:1.97-slim-bookworm
FROM rust:1.97-slim-bookworm@sha256:2775a09d208ff0d7c1f50490c45b62db929e87ba1dcbc3f2132ac71a704bcdd3 AS opaque
WORKDIR /src
COPY crypto/naisho-opaque crypto/naisho-opaque
# Locked: exactly the crates in Cargo.lock, or the build fails.
RUN cargo build --release --locked --manifest-path crypto/naisho-opaque/Cargo.toml

# mcr.microsoft.com/dotnet/sdk:10.0
FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:212fe4cb74627d5adf9817a4088906ae3edff1bd853bb27565d4b46731efe61e AS build
WORKDIR /src
COPY Directory.Build.props global.json ./
COPY server server
ARG VERSION=0.0.0-dev
ARG GIT_SHA=""
RUN dotnet restore server/src/Naisho.Server --locked-mode && \
    dotnet publish server/src/Naisho.Server -c Release -o /app --no-restore -p:Version="$VERSION" -p:SourceRevisionId="$GIT_SHA"

# mcr.microsoft.com/dotnet/aspnet:10.0
FROM mcr.microsoft.com/dotnet/aspnet:10.0@sha256:1a48394b6f29d3a32c79d9edecd4abda0ecbe8776d567dbfc4590ed6979c740c
ARG VERSION=0.0.0-dev
ARG GIT_SHA=""
ARG BUILT_AT=""
WORKDIR /app
COPY --from=build /app .
COPY --from=opaque /src/crypto/naisho-opaque/target/release/libnaisho_opaque.so ./
COPY LICENSE THIRD-PARTY-NOTICES.md ./
RUN printf '%s\n' "$VERSION ($GIT_SHA, $BUILT_AT)" > /app/VERSION
ENV ASPNETCORE_URLS=http://+:8080 \
    Naisho__DataPath=/data
EXPOSE 8080
# Blob files live here; owned by the app user so the named volume starts out writable for it.
RUN mkdir -p /data && chown app:app /data && chmod 700 /data
USER app
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s CMD ["dotnet", "/app/Naisho.Server.dll", "healthcheck"]
ENTRYPOINT ["dotnet", "Naisho.Server.dll"]
