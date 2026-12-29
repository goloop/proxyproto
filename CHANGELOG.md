# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.1] - 2026-12-29

### Fixed
- A LOCAL command that is not allowed is refused right after its fixed part, as before 1.1.0. `ReadV2`, and a listener without `AllowLocal`, used to read the announced address block first: they waited for it, took it from the stream, and reported the end of input in place of `ErrHeader` when it was missing.

## [1.1.0] - 2026-12-29

### Added
- `Config.AllowLocal` and `Conn.Local` for health checks sent with the LOCAL command.
- `Conn.ReadFrom` and `Conn.WriteTo` keep the fast copy path of the backend socket.

### Fixed
- A passing accept failure, such as a lack of file descriptors, no longer closes the listener.
- IPv4-mapped IPv6 addresses from a proxy on a dual-stack socket are accepted and reported as IPv4.

## [1.0.0] - 2026-12-23

First release.

### Added
- `Listener` for mandatory PROXY protocol v2 headers from allowlisted upstream addresses.
- `ReadV2` for IPv4 and IPv6 headers with CRC32C validation.
- Concurrent handshakes with a deadline and a limit on pending clients.
