# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-23

First release.

### Added
- `Listener` for mandatory PROXY protocol v2 headers from allowlisted upstream addresses.
- `ReadV2` for IPv4 and IPv6 headers with CRC32C validation.
- Concurrent handshakes with a deadline and a limit on pending clients.
