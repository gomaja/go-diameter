# Diameter Sy interface

Run against a Sy server with `-hello` to send a Spending-Limit-Request and
wait for a Spending-Limit-Answer. The client loads `sy.Dictionary()` directly.
Use `-ssl` for TLS over TCP. For SCTP with mutual DTLS, see
[examples/dtls_sctp](../../dtls_sctp).
