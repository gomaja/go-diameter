# Diameter over DTLS/SCTP wire tests

Run from the repository root with Bash, Python 3.9+, Go and a Linux Docker engine with SCTP, SCTP-AUTH, the SCTP iptables match and permission to run privileged containers. Use an isolated test engine. The script changes the SCTP sysctl and INPUT rules inside the peer namespaces.

```sh
export GOCACHE=/private/tmp/gd-pr14a-build
export GOLANGCI_LINT_CACHE=/private/tmp/gd-pr14a-build/lint
go mod download
bash diam/testdata/dtlswire/run.sh
```

The optional first argument names a new evidence directory. By default the runner prints a unique path under `$GOCACHE`. The default image is `gd-dtls-sctp-test:rocky9`. Override it with `DTLS_WIRE_IMAGE`. The runner resolves the image ID once, mounts the checkout read-only and uses a throwaway builder. When the Go module cache contains the project dependencies it mounts the cache read-only and builds offline with `GOPROXY=off`. Refresh an incomplete cache with `go mod download`.

The two privileged peers each have an interface on each of two private bridges. The builder creates one short-lived test CA and issues P-256 certificates for both DNS names and both sets of IP addresses. A second CA uses the same subject and a different key so issuer selection can send the untrusted leaf. Each peer receives its own credentials. The builder and peers keep private keys in their writable layers. The runner removes its labeled containers and networks on exit.

## Build the image

Use a directory containing the official `openssl-3.5.10.tar.gz` source release as the Docker build context. The checksum and OpenSSL configuration match the pinned transport's interoperability build. The SCTP BIO requires `enable-sctp` and Linux SCTP headers at configure time.

```sh
docker build -t gd-dtls-sctp-test:rocky9 -f - . <<'DOCKER'
FROM golang:1.27 AS toolchain
FROM rockylinux:9
RUN dnf --enablerepo=crb install -y gcc make perl-core pkgconf-pkg-config \
        lksctp-tools-devel wireshark-cli iptables-nft tar gzip findutils && dnf clean all
COPY --from=toolchain /usr/local/go /usr/local/go
COPY openssl-3.5.10.tar.gz /tmp/
RUN cd /tmp && \
    echo '809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03  openssl-3.5.10.tar.gz' | sha256sum -c - && \
    tar xzf openssl-3.5.10.tar.gz && cd openssl-3.5.10 && \
    ./Configure enable-sctp no-tests --prefix=/opt/openssl --libdir=lib && \
    make -j"$(nproc)" && make install_sw && make install_ssldirs
ENV PATH="/opt/openssl/bin:/usr/local/go/bin:${PATH}" \
    LD_LIBRARY_PATH=/opt/openssl/lib PKG_CONFIG_PATH=/opt/openssl/lib/pkgconfig
DOCKER
```

The build log records Go module versions, OpenSSL build information, compiler version, linked libraries, and source and binary hashes. The C executable also checks the runtime version. The `dtlswire` tag and Linux constraint isolate the Go probe. GCC builds the C file separately.

## What must pass

| Scenario | Endpoint and capture evidence |
| --- | --- |
| `go-full` | Both INITs advertise two IPv4 addresses, four streams and SCTP-AUTH. Mutual authentication, CER/CEA, DWR/DWA, 16,380 and 16,384 byte ordered credit exchanges, local 16,388 byte rejection, 512 byte follow-up and 1,024 byte unordered exchange. Plaintext CER/CEA and CCR/CCA run separately on 3868. |
| `go-auth-fail` | The client sends a certificate. The server reports an untrusted chain. No application record or accepted connection is allowed. |
| `go-restart` | The first client uses port 45868 and zero linger. Receiver INPUT drops its SIGKILL-induced ABORT. The counter must advance before the rule is removed. A new INIT on the same tuple must lead to server retirement and ABORT within one second of COOKIE ECHO, without an alert. A different port must complete fresh authentication and credit exchange. |
| `go-client-openssl-server` | Go sends CER, DWR, 16,384 byte ordered CCR and 1,024 byte unordered CCR to the C peer. Both peers verify the exchange and close. |
| `openssl-client-go-server` | The C peer initiates the same sequence and checks the answers including both transaction IDs, AVP values, PPID and delivery metadata. |

Each case saves both pcapng files, capture logs, endpoint logs and analysis results. A zero exit requires successful endpoints and independent analysis of both captures. A failing case may have partial artifacts. The server log contains JSON events for accepted associations, CEA security, credit requests, handshake failures and DTLS generation retirement.

The Go client uses `sm.Client.DialEndpoint` and verifies the accepted CEA metadata and transport state. The public parsed CEA omits the raw Inband-Security-Id. Both servers therefore check the value on their outgoing CEA and the C client checks it on receipt. The two endpoints check the decrypted Diameter messages. Encrypted captures alone cannot identify AVPs, prove certificate verification, derive the exporter key or distinguish close_notify from another encrypted alert.

The analyzer uses tshark's raw frame bytes and IP offset to preserve packet boundaries and AUTH coverage of bundled chunks. It reconstructs SCTP messages by direction and consecutive TSNs. The pinned AES-128-GCM profile has 37 bytes of overhead. Both directions must carry the complete maximum record in multiple DATA chunks. PPID 47 is mandatory for every Diameter record on 5868 and all Go DTLS controls. Only the OpenSSL BIO's non-application records may use PPID zero. The [OpenSSL client Finished exception](https://github.com/openssl/openssl/issues/28998) is confined to that handshake record. Every application record and final protected alert requires key 1.

Recheck saved evidence with local tshark or run the synthetic tests without Docker or tshark.

```sh
python3 diam/testdata/dtlswire/analyze.py go-full "$evidence/go-full/client.pcapng"
python3 -m unittest discover -s diam/testdata/dtlswire -p '*_test.py' -v
bash -n diam/testdata/dtlswire/run.sh
```

This five-case matrix qualifies the requested DTLS 1.2 interoperability profile. Resource exhaustion, cancellation, path failover and other cipher suites are outside this matrix.

## Standards and interpretation

The Diameter checks follow [RFC 6733 §§2.1.1, 3, 4.1, 5.3, 5.5, 6.10 and 11.5](https://datatracker.ietf.org/doc/rfc6733/) and [RFC 8506 §§3.1–3.2](https://datatracker.ietf.org/doc/rfc8506/). The peers use literal IPv4 addresses with fixed certificate names. The Diameter updates for [realm routing](https://datatracker.ietf.org/doc/rfc7075/) and [DNS service labels](https://datatracker.ietf.org/doc/rfc8553/) do not change these exchanges.

This is the [RFC 6083](https://datatracker.ietf.org/doc/rfc6083/) profile with [RFC 8996](https://datatracker.ietf.org/doc/rfc8996/) applied. The [TSVWG list](https://datatracker.ietf.org/wg/tsvwg/documents/) distinguishes the expired DTLS-over-SCTP revision from ongoing SCTP DTLS Chunk work. The latter uses a different transport design. Restart evidence follows [RFC 9260 §5.2.4.1 with verified erratum 7387](https://www.rfc-editor.org/errata_search.php?rfc=9260&rec_status=15&presentation=records). A new INIT alone cannot establish that the receiver retained the old association. The drop counter, cookie exchange, retirement event and server ABORT must agree.

The following errata were recorded for review and have no effect on the assertions. This list reflects the records available during implementation and is partial.

| Document | Held for document update | Rejected |
| --- | --- | --- |
| [RFC 4895](https://www.rfc-editor.org/errata/rfc4895) | 995 | — |
| [RFC 6083](https://www.rfc-editor.org/errata_search.php?rfc=6083) | 5744 | 6323 |
| [RFC 6458](https://www.rfc-editor.org/errata/rfc6458) | 4921, 6113, 6114, 6116 | 6081, 6131, 6132, 6133 |
| [RFC 8996](https://www.rfc-editor.org/errata_search.php?rfc=8996) | 7769 | — |
| [RFC 9260](https://www.rfc-editor.org/errata_search.php?rfc=9260&rec_status=15&presentation=records) | 8772 | 7988, 8387, 8774 |
