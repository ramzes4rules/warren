# Security policy

## Reporting a vulnerability

Do not open a public issue. Report privately through GitHub:
**Security → Report a vulnerability** in this repository.

Please include the affected version, a description, and if possible a
reproducer. We answer within 3 working days.

## Supported versions

Before v1.0 only the latest release receives fixes. After v1.0 the latest
minor release does.

## Upstream security releases

The library contains a fork of golang.org/x/crypto/ssh (`internal/xssh`).
When the Go team publishes a security release of golang.org/x/crypto, we
release an update within **72 hours** (`scripts/xssh-sync.sh <version>`).
The minimum supported upstream version is v0.52.0.

Issues that also affect golang.org/x/crypto or github.com/pkg/sftp are
reported to their maintainers as well (for x/crypto: security@golang.org).
