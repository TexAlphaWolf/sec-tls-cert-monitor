# Changelog

## 1.0.1

The weekly Live check against badssl.com no longer fails when one of its hosts is down. An unreachable host is tried again after 30 seconds; if it is still unreachable its case is reported as skipped. The run fails only when a reachable host contradicts what it is built to show, or when no host can be reached at all. No change to tlswatch itself.

## 1.0.0

First release. Reads the certificate with a small DER/X.509 reader (no dependencies), asks OpenSSL whether a normal client would trust it, offers each TLS version and each class of weak cipher suite on its own, and grades every host A to F with reasons. Targets from the command line or a TOML file, STARTTLS for SMTP, IMAP and POP3, text / JSON / Prometheus output, a `serve` mode that exports metrics, a Docker image, alert rules, and tools that measure the parser, corrupt-input handling, diagnoses and speed.
