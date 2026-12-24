# Changelog

## 1.0.1

tlswatch: when the verifying handshake fails for a reason other than the certificate (the server closed the connection, a timeout), it is tried once more after a second before the host gets a `verification-failed` finding. The server answered a moment before, so such a failure is usually a dropped connection, not a property of the server.

Live check against badssl.com: a host that is unreachable, or whose verifying handshake breaks off, is tried again after 30 seconds; if it still is, its case is reported as skipped instead of failed. The run fails only when a reachable host contradicts what it is built to show, or when no host can be reached at all. It also opens fewer connections at once (3 hosts in parallel instead of 6), because badssl.com drops connections under load.

## 1.0.0

First release. Reads the certificate with a small DER/X.509 reader (no dependencies), asks OpenSSL whether a normal client would trust it, offers each TLS version and each class of weak cipher suite on its own, and grades every host A to F with reasons. Targets from the command line or a TOML file, STARTTLS for SMTP, IMAP and POP3, text / JSON / Prometheus output, a `serve` mode that exports metrics, a Docker image, alert rules, and tools that measure the parser, corrupt-input handling, diagnoses and speed.
