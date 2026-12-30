# go-diameter

[![Go Reference](https://pkg.go.dev/badge/github.com/gomaja/go-diameter.svg)](https://pkg.go.dev/github.com/gomaja/go-diameter)

`go-diameter` is a standards-first Diameter stack for Go. It provides message
encoding and decoding, AVP data types, XML dictionaries, client and server APIs,
peer state machines, test helpers, and examples for building Diameter clients,
servers, and agents.

## Installing

```sh
go get github.com/gomaja/go-diameter@main
```

Go 1.26 or later is required.

There are no releases and no tags: the module is followed on its `main`
branch, and Go records each commit you get as a `v0.0.0-…` pseudo-version.
Its go-sctp dependency is followed on `main` too.

Every version published so far is retracted: `v1.0.0`, `v2.0.3+incompatible`
and `v3.0.2+incompatible`, published before this repository was maintained
here, and `v1.1.0` and `v1.1.1`. `v1.1.1` was published only to carry the
retraction in its `go.mod`, because Go reads retractions from the newest
version. With no version left to choose, `go get
github.com/gomaja/go-diameter`, `@latest` and `go get -u` resolve to the
newest commit on `main`, as `@main` does.

A module that still requires a retracted version, or a pseudo-version
recorded for a `main` commit before the retraction (`v1.1.1-0.…`), gets a
retraction warning from `go get` and `go list -m -u`. Those versions sort
above every `v0.0.0-…` pseudo-version, so `go get -u` leaves such a module
where it is, and `go get github.com/gomaja/go-diameter@main` moves it to
`main`. The same holds for go-sctp: a build in which another module still
requires a `v1.…` version of go-sctp keeps that older go-sctp until every
such module moves to go-sctp's `main` with `go get
github.com/gomaja/go-sctp@main`.

## Why This Library

- Implements the Diameter base protocol model with Go-native APIs for messages,
  AVPs, dictionaries, handlers, clients, and servers.
- Tracks the current Diameter RFC set and verified errata instead of relying on
  obsolete RFC references.
- Supports TLS/TCP and externally protected TCP and SCTP. On Linux,
  `github.com/gomaja/go-dtls-sctp` provides native DTLS/SCTP (RFC 6083,
  updated by RFC 8996).
- Keeps custom decoders in an immutable `datatype.DecoderRegistry` and shares
  admission limits across listeners and dialers through `diam.Runtime`.
- Exposes typed `diam.Observer` events, local diagnostics and structured
  `log/slog` records. Optional modules provide OpenTelemetry through
  `oteldiam.Instrumentation` and DNS peer discovery through `dnsdiam`.
- Includes examples for clients, servers, DTLS/SCTP, snooping, grouped AVPs,
  S6a, Wireshark dictionary conversion and benchmarking.
- Gates every change on formatting, tests on both supported Go releases with
  SCTP, race tests, vet across architectures, static analysis, vulnerability
  scanning, Windows tests, secret detection and CodeQL, run locally with
  `make check`. CI runs the short test suite in a Linux container.

## Quick Start

The quick start uses unprotected TCP for local testing. Run the sample server:

```sh
go run github.com/gomaja/go-diameter/examples/server@main
```

In another terminal, run the sample client and send a request:

```sh
go run github.com/gomaja/go-diameter/examples/client@main -hello
```

For S6a clients and servers, see `examples/s6a_client` and
`examples/s6a_server`. For the S6a proxy service, see Magma's upstream
[`feg/gateway/services/s6a_proxy`](https://github.com/magma/magma/tree/master/feg/gateway/services/s6a_proxy).

The hello examples construct a selected parser, load a small custom
dictionary, and pass that same parser to the client or server and state
machine. They perform CER/CEA capability exchange, send a request, and handle
the answer.

## Package Map

- `diam`: messages, AVPs, clients, servers and handlers. Typed endpoints
  cover TCP, TLS/TCP, SCTP and DTLS/SCTP. `Runtime` shares admission limits
  and `Observer` delivers typed lifecycle events alongside local diagnostics.
- `diam/avp`: Diameter AVP codes and flags.
- `diam/datatype`: Diameter AVP data types such as `UTF8String`,
  `Unsigned32`, `DiameterIdentity`, `Address`, grouped values and the
  immutable `DecoderRegistry`.
- `diam/dict`: XML dictionary parser and base definitions. Application
  packages such as `diam/dict/gx` expose immutable descriptors with automatic
  prerequisite inclusion (`dict.New(gx.Dictionary())`). Parsers support
  runtime XML loading and AVP registration while messages are decoded.
- `diam/dict/all`: explicit selection of every shipped dictionary for
  diagnostic programs such as `examples/snoop`.
- `diam/peer`: managed peers, request correlation, reconnect and failover.
- `diam/sm`: peer state machines for CER/CEA and DWR/DWA handling.
- `diam/sm/smparser`: helpers for parsing state-machine messages.
- `diam/sm/smpeer`: peer metadata attached to accepted connections.
- `diam/diamtest`: server test helpers analogous to `net/http/httptest`.
- [`oteldiam`](oteldiam): optional OpenTelemetry module. `Instrumentation`
  connects request tracing, lifecycle events and runtime metrics.
- [`dnsdiam`](dnsdiam): optional DNS discovery module for direct dialing
  and managed peer leases.

See the full API documentation at
[pkg.go.dev/github.com/gomaja/go-diameter](https://pkg.go.dev/github.com/gomaja/go-diameter).

## Accepted connection renewal

DTLS/SCTP associations never renew in place. On SCTP restart, the transport
immediately aborts the stale association and retires its generation with
`diam.DTLSAssociationRestart`. Reconnecting requires a new SCTP association,
DTLS handshake and CER/CEA exchange (RFC 6083 §4.2).

Accepted SCTP associations without DTLS subscribe to restart notifications.
A restart retires one `diam.Conn` and creates a fresh generation on the same
socket before admitting its next CER (RFC 9260 §5.2.4; RFC 6458 §6.1.1; RFC 6733 §§5.6–5.6.1).
Both `sm.StateMachine` and `peer.Manager` implement `diam.RetireHandler`.
Manager retires only the accepted responder session; an outbound election
candidate remains available (RFC 6733 §§5.6, 5.6.4). A handler without this
interface causes the physical connection to close. Dialed SCTP associations also
subscribe to restart notifications: on peer restart, `diam.Server` immediately
fences writes, discards buffered pre-restart fragments, and aborts the stale
connection so `peer.Manager` fails over pending requests and reconnects on a
fresh association, while `sm.StateMachine` surfaces connection loss via
`CloseNotify` and `DispatchDone` for the application to handle.

CER renewal within a healthy TLS/TCP connection remains supported by the
opt-in policy below.

The old Conn becomes Closed and closes CloseNotify immediately. Its Context keeps
its old values; its DispatchDone closes after its Server callbacks return. Old
writes match both `net.ErrClosed` and `diam.ErrConnectionRetired`, and old Close
and stream setters cannot affect the new generation. Applications using
StateMachine own business request failure/failover: listen to CloseNotify for
loss and DispatchDone for callback cleanup. Old `StateMachine.Disconnect`
waiters return `sm.ErrDisconnectClosed`. Manager claims its pending requests
once and fails them over to another eligible peer, preserving End-to-End ID,
payload and deadline while assigning a fresh Hop-by-Hop ID and setting T
(RFC 6733 §5.5.4). It does not replay them to the same actor after renewal.
A previously Open managed peer goes DOWN, then REOPEN after the new exchange;
three matching new-generation DWAs restore eligibility (RFC 3539 §3.4.1,
Appendix A). OnPeerEvent reports retirement with a Reason wrapping
`diam.ErrConnectionRetired`; an unbound session has no peer event.

`Server.OnNewConnection` runs once per physical connection. `HandleAccept` and its
cleanup run once per accepted generation. `Server.OnConnectionRestart` runs after
the new HandleAccept and before its CER. The new Context starts from
Background, and the hook may rebuild application values. Discover
`diam.ConnLifecycle`, `diam.RetireHandler` and `diam.AcceptedCERHandler` with ConnAs
and HandlerAs; middleware should expose Unwrap.

Shutdown takes precedence over renewal. It abandons a renewal in progress and
closes the physical connection once, terminating CloseNotify readers. A retired
Conn does not receive `OnShutdownConnection`: after an SCTP association restart
it cannot send a DPR to the old peer (RFC 9260 §5.2.4; RFC 6733 §5.4). Shutdown
still waits for Server callbacks to return, subject to its context deadline.

By default, both `sm.StateMachine` and `peer.Manager` ignore a base CER received
with valid header bits on a connection whose capabilities exchange has completed:
they log it at Warn, send no answer and keep the connection open. Manager preserves
its session, watchdog and pending requests. This is library policy: [RFC 6733 §5.6](https://www.rfc-editor.org/rfc/rfc6733.html#section-5.6)
has no row for a CER on the open connection itself; `R-Conn-CER -> R-Reject`
concerns a CER on a new connection (§5.6.1). Both handlers report the ignored CER
through `sm.Settings.OnProtocolError` as `ProtocolUnexpectedMessage`, with
`Closing=false` and `ProtocolReplyNone`. A CER with invalid header bits instead
receives 3008 and the connection closes after the answer, both before and after
CER/CEA. It never reaches `OnCER`. T and reserved bits do not invalidate a
repeated CER's header. An externally admitted StateMachine whose
`smpeer.Metadata` has no CEA silently consumes a valid repeated CER without
`OnCER` or a protocol-error report; invalid headers still receive 3008 and close.

For transports that cannot signal restart, `Server.RenewAcceptedCER` optionally
interprets a subsequent admitted base CER as fresh admission. It defaults to
false and applies to both handlers through `AcceptedCERHandler`: the accepted
generation must be admitted, live and non-Closing. Manager additionally requires
its current active responder. Its ordered admission commits a preceding DPR
before eligibility is checked. Reserved command-flag bits are ignored for renewal;
P and E remain invalid and receive 3008 from the current generation. With renewal
disabled or ineligible, a CER with valid header bits follows the ignored-CER
policy above. Renewal cannot distinguish a retry from a restart. RFC 6733 §1.1.3 deprecates Open-state capability exchange; RFC 6737 §§3–4
defines capability updates separately.

Use the handler-visible Conn for transport operations. `Connection()` preserves
its original raw type, whose reads, Close and deadlines can bypass generation
fences. Only one transport reader is supported. A caller-supplied go-sctp
NotificationHandler must synchronously return `TransportRestartError` for restart
or select CER renewal. Retirement has a one-second bound; failure closes the
physical connection. A further restart while old Server callbacks remain also
closes it. Slow callbacks and full dispatch capacity can delay detection.

The [SCTP restart wire test](diam/sm/testdata/sctprestart/README.md) runs two
privileged containers, verifies restart notification ordering on the shared host
kernel and checks CER/CEA recovery from source port 43868. It includes commands
for comparison with an unchanged checkout. The [Manager wire harness](diam/peer/testdata/sctprestart/README.md)
also checks alternate-peer failover, three-probe watchdog recovery and the
original request deadline in two privileged containers.

Each rig starts its scenario only once both captures have started, and starts
each dialer only once its SCTP listener appears in that container's
`/proc/net/sctp/eps`. `SCTP_WIRE_READY_TIMEOUT` bounds each of these waits in
whole seconds (default 20), and `SCTP_WIRE_READY_KILL_AFTER` (default 5s) is the
grace before a stalled Docker call in a wait is killed. A process that exits
first fails the wait at once, and its log is printed.

The [DTLS/SCTP wire harness](diam/testdata/dtlswire/README.md) uses two Linux
containers for packet capture and interoperability checks with OpenSSL 3.5.10.

## Protocol error notifications

`sm.Settings.OnProtocolError` observes protocol conditions the state machine
answers, discards or handles by closing the connection. `peer.Manager` honours
the same setting independently of its `OnPeerEvent` queue. Each
`diam.ProtocolErrorEvent` carries the exact handler-visible `Conn`, a copied
header and receive stream, a classified `*diam.ProtocolError`, the closing
decision and the reply status. Use `errors.Is(event.Err, diam.ProtocolInvalidDWR)`
or `errors.As` to classify errors without parsing logs. Existing protocol
responses, connection policy and logging remain unchanged.

Callbacks run synchronously on the reporting worker after its handling attempt
and existing logs. Manager commits protocol state in its actor, then releases
Server admission and delivers message notifications on the originating handler
or reader. Timer-originated Manager decisions use a completion worker, so an
observer cannot hold the actor's retirement acknowledgement. A successful
state-machine reply has been written before delivery; Manager replies may only
be queued. Neither status confirms receipt by the peer. Callbacks may overlap,
including for one connection, and must return promptly: blocking delays the owning worker.
Manager reserves notification storage with admitted work; notifications are not
dropped through its OnPeerEvent queue. A callback panic is recovered and
logged at Error as `diam: protocol error callback panicked`; the selected
protocol action continues. Configure the hook before use.

Both front ends close the connection when a required CEA, DWA, DPA or error
answer cannot be built, queued or completely written. Local required-answer
failures use `ProtocolReplyFailure`; a rejection retains its original condition
when the failure occurs during that handling attempt. Manager can report
`ProtocolReplyQueued` first and a separate `ProtocolReplyFailed` completion
if its writer later fails. A queued status never claims that bytes were written.

Metadata and normalized errors are safe to retain: they contain no message,
AVPs or parser error graph. Retaining the event also retains its `Conn`.
`Closing` records the library's decision, rather than a live connection-state
query; false does not prevent another worker from closing the connection.
Timer events have no header. Work admitted before retirement keeps its original
generation's `Conn` and may notify after `CloseNotify`; that channel does not
drain callbacks. A successful accepted CER renewal emits no protocol error.

A callback may call `Conn.Close()` to apply application policy. It must not
synchronously call `Disconnect`, `Manager.Close`, shutdown/wait operations, or
wait for later inbound traffic. Closing from a Manager callback can discard an
answer whose status is `ProtocolReplyQueued`. Applications that need asynchronous
delivery own their buffering and overflow policy. Custom handlers can implement
`diam.ProtocolErrorObserver`; Server and ServeMux discover observers through
`HandlerAs` and `Unwrap`, including matching routes and `ALL` fallbacks.

## Standards Posture

The library is maintained against the current published Diameter specifications,
their updates, and verified errata. Standards-sensitive changes should be tied
to exact document sections and, where relevant, errata IDs.

Core IETF references:

- [RFC 6733](https://www.rfc-editor.org/rfc/rfc6733): Diameter Base Protocol,
  updated by [RFC 7075](https://www.rfc-editor.org/rfc/rfc7075) and
  [RFC 8553](https://www.rfc-editor.org/rfc/rfc8553).
- [RFC 9260](https://www.rfc-editor.org/rfc/rfc9260): SCTP (obsoletes RFC 4960).
  [RFC 4895](https://www.rfc-editor.org/rfc/rfc4895) defines SCTP-AUTH and
  [RFC 6458](https://www.rfc-editor.org/rfc/rfc6458) describes the SCTP sockets API.
- [RFC 6083](https://www.rfc-editor.org/rfc/rfc6083): DTLS over SCTP, updated by
  [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996), which deprecates TLS 1.0,
  TLS 1.1 and DTLS 1.0.
- [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846): TLS 1.3.
- [RFC 7683](https://www.rfc-editor.org/rfc/rfc7683) (updated by
  [RFC 8581](https://www.rfc-editor.org/rfc/rfc8581)),
  [RFC 8583](https://www.rfc-editor.org/rfc/rfc8583) and
  [RFC 7944](https://www.rfc-editor.org/rfc/rfc7944): overload control, load
  information and DRMP.
- [RFC 8506](https://www.rfc-editor.org/rfc/rfc8506): Diameter
  Credit-Control Application, with
  [RFC 5777](https://www.rfc-editor.org/rfc/rfc5777) traffic classification
  and QoS.
- [RFC 7155](https://www.rfc-editor.org/rfc/rfc7155): Diameter Network Access
  Server Application.
- [RFC 5516](https://www.rfc-editor.org/rfc/rfc5516): 3GPP EPS Diameter
  command-code registration.

Two active working group drafts provide non-normative context.
[`draft-ietf-tsvwg-sctp-dtls-chunk`](https://datatracker.ietf.org/wg/tsvwg/documents/)
proposes an SCTP DTLS chunk.
[`draft-ietf-tls-rfc9147bis`](https://datatracker.ietf.org/wg/tls/documents/)
revises DTLS 1.3. The native transport uses DTLS 1.2 with RFC 6083 framing.

The dictionary descriptors and the documents they follow:

| Descriptor | Applications | Specification |
| --- | --- | --- |
| `dict.Base()` | 0 Common Messages, 3 Base Accounting | RFC 6733, RFC 7075, RFC 7683, RFC 8581, RFC 8583, RFC 7944 |
| `creditcontrol.Dictionary()` | 4 Credit-Control | RFC 8506, RFC 5777 |
| `nasreq.Dictionary()` | 1 Network Access Server | RFC 7155 |
| `rorf.Dictionary()` | 4 Ro, 3 Rf | 3GPP TS 32.299 V19.0.0, oneM2M TS-0004 V5.2.0 Annex A |
| `gx.Dictionary()` | 16777238 | 3GPP TS 29.212 V20.0.0 |
| `rx.Dictionary()` | 16777236 | 3GPP TS 29.214 V20.0.0 |
| `sy.Dictionary()` | 16777302 | 3GPP TS 29.219 V19.0.0 |
| `cx.Dictionary()` | 16777216 Cx/Dx | 3GPP TS 29.229 V19.1.0 |
| `sh.Dictionary()` | 16777217 | 3GPP TS 29.329 V19.1.0 |
| `s6a.Dictionary()` | 16777251 S6a/S6d | 3GPP TS 29.272 V20.0.0 |
| `s13.Dictionary()` | 16777252 S13/S13' | 3GPP TS 29.272 V20.0.0 |
| `s6c.Dictionary()` | 16777312 | 3GPP TS 29.338 V20.0.0 |
| `sgd.Dictionary()` | 16777313 SGd/Gdd | 3GPP TS 29.338 V20.0.0 |
| `swx.Dictionary()` | 16777265 | 3GPP TS 29.273 V19.2.0 |

Import only the application packages you need and construct a parser explicitly:

```go
import (
    "github.com/gomaja/go-diameter/diam/dict"
    "github.com/gomaja/go-diameter/diam/dict/gx"
)

dictionary, err := dict.New(gx.Dictionary())
if err != nil {
    return err
}
// Use dictionary for sm.Settings.Dict, sm.Client.Dict, and diam.Server.Dict.
```

Every application descriptor includes base and its prerequisites. Credit-Control
and Ro/Rf select both charging sources and NASREQ; Sy, Gx, Rx, and S6c include
that charging selection. Cx includes NASREQ, Sh includes Cx, S6a and SGd include
S6c, and SWx includes S6a. NASREQ and S13 require only base. Selecting a
descriptor can therefore advertise prerequisite applications during capability
inference. Configure explicit capability lists when the peer should offer a
narrower set.

`dict.New(dict.Base())` creates a base-only parser; `dict.New()` and the zero
`dict.Parser` are empty. `dict.Default` is a shared parser that initially
contains base only. Imports never register application definitions globally.
Construct a local parser and pass the same instance throughout the stack when
using application XML or custom definitions. Each parser has independent
registrations, policy, and updates; selected sources load in canonical filename
order. `dict.New(all.Dictionary())` explicitly selects the full corpus.

Each was the latest published version when its dictionary was last audited.
AVPs a specification reuses from another document follow that document's
version, cited next to the definition in the XML. Specification defects found
while extracting the dictionaries, and how each is resolved, are recorded in
the XML comments and in [diam/dict/testdata/README.md](diam/dict/testdata/README.md).

### Errata

Verified errata correct the published specifications. The dictionary XML cites
the corrections it uses. The table includes transport and security findings
from the 2026-12-21 review. Held, Reported and Rejected entries do not change
the implementation.

| Erratum | State | Disposition |
| --- | --- | --- |
| RFC 6083 5744 | Held | §4.8 retains the AUTH key transition between `ChangeCipherSpec` and `Finished`. |
| RFC 6083 6323 | Rejected | The 16,384-byte application record limit stands (§§1.1, 3.2). |
| RFC 9260 7148, 7387, 8402 | Verified Technical | INIT ACK receive window (§3.3.3) and T1-cookie timer corrections (§§5.2.4.1, 5.1.6). |
| RFC 9260 8772 | Held | Chunk Length wording. |
| RFC 6458 6111, 6115 | Verified Technical | Clarifies `SCTP_EOR` usage and removes `SCTP_BOUND` from association states (§8.2.1). |
| RFC 6458 4921, 6113, 6114, 6116 | Held | Socket API clarifications in §§9.1, 6.1.1, 9.5 and 6.1.2. |
| RFC 4895 995 | Held | Unused reference in §11. |
| RFC 8996 7769 | Held | Editorial clarification of `random` in §1.1. |
| RFC 9846 9040 | Verified Technical | Appendix E.2 excludes TLS versions earlier than 1.2. |
| RFC 9846 9042, 9043, 9161, 9404, 9157 | Reported | Pending review of §§4.2.3, 1.2, 4.2.2 and Appendix F.1. |
| RFC 6733 4210 | Held | Rewords the Disconnect-Cause value descriptions; no protocol change. |
| RFC 6733 4234 | Held | Corrects "Disconnection-Reason" to Disconnect-Cause in prose; the dictionary already uses Disconnect-Cause. |
| RFC 6733 5084 | Held | Origin-State-Id wrapping from 4294967295 to 0. The library infers nothing from a peer's Origin-State-Id; it sends the configured value and omits 0 (§8.16), so how a persisted value wraps is the application's choice. |
| RFC 6733 6832 | Reported | DIAMETER_OUT_OF_SPACE (4002) applies to any request, not only accounting; the library does not restrict where it is used. |
| RFC 7155 6029 | Reported | QoS-Filter-Rule's flag cell is blank; the dictionary permits M and forbids V (RFC 6733 §4.1), which fits either reading. |
| RFC 5777 2337 | Held | Its corrected text renames code 569; the dictionary keeps the published Absolute-End-Fractional-Seconds. |
| RFC 7683 5277, 5278 | Reported | OC-Feature-Vector is a bit field; the dictionary types it Unsigned64 with no enumerated values, which fits either reading. |

RFC 6733 Rejected errata 4209, 4462, 4463, 4473, 4931 and 6833 are not applied.

Dictionaries make application AVPs and commands available to the stack. They do
not replace the application-specific business logic, session policy, charging
logic, or deployment rules required by an operator system.

3GPP dictionary coverage is release-sensitive. Validate the dictionary and any
application behavior against the exact 3GPP or ETSI release used by the target
network before claiming interface compliance for a deployment.

### Decoder profiles

Use a separate parser for each independent set of codecs. The zero
`datatype.DecoderRegistry` and `datatype.Decode` use the built-in decoders.
Registry updates return new values. For example, a dictionary can give a
four-byte counter its own XML type name while reusing the unsigned decoder.

```go
registry, err := datatype.BuiltinDecoders().WithType(100, "VendorCounter", datatype.DecodeUnsigned32)
if err != nil {
    return err
}
parser, err := dict.NewParserWithDecoders(registry, "vendor.xml")
if err != nil {
    return err
}
```

Use `parser.RegisterDecoder` to replace a datatype decoder, or
`parser.RegisterAVPDecoder` to override a single application, vendor and code.
An exact override takes priority even when the application inherits its AVP
definition. Other applications retain their own codecs. Grouped decoding
always uses the message decoder's nesting limit. Custom decoders must support
concurrent calls and copy any bytes they retain.

Use `parser.SetDecoders` to change codecs while preserving existing type
bindings. Use `parser.ReplaceProfile` to replace XML and codecs atomically.
Include all XML sources to keep in the new profile. Programmatic registrations,
exact overrides and parser policy carry over. If validation fails, the old
snapshot remains current. Decoded messages and requests created with
`diam.NewRequest` keep their dictionary revision. The request's P bit,
AVP lookups, validation and answers all use that revision. Call
`RebindDictionary` to opt into a newer revision.

For standalone values, `datatype.Time`, `datatype.IPv4` and
`datatype.Address` provide `MarshalBinary` for checked encoding into a new
slice and `SerializeTo` for encoding into a caller-provided buffer.

### Dictionary Inheritance

An application declares the applications whose AVPs it reuses in XML, for
example `<application id="3" name="Base Accounting" inherits="4">`. The
`inherits` attribute holds one or more whitespace-separated decimal
application IDs from 0 through 4294967294; omit it for none. An empty
attribute, signs, commas and hexadecimal notation are rejected. Repeated
declarations of one application contribute an ordered union of parents, and
duplicates are ignored.

An application's own AVPs take precedence, then its ancestors in breadth-first
parent order, with base application 0 always last. Commands and vendor
declarations are not inherited; command lookup keeps its separate base
fallback. An application no dictionary declares falls back only to base, even
when it uses a familiar bundled ID. A custom dictionary that uses another
application's AVPs in its rules names that application in `inherits`.

Inheritance is resolved when a dictionary snapshot is built, and any of these
rejects the whole load or registration, leaving the current snapshot in place:

- a non-base parent no dictionary declares in this load or an earlier one
  (`dict.ErrNotFound`, naming the child and the parent); registration alone
  does not declare an application;
- the Relay identifier 4294967295 (RFC 6733 §2.4) as a parent, even if
  declared;
- a cycle, including base inheriting another application
  (`dict.ErrParentCycle`);
- two non-base direct parents resolving a name to different code/vendor
  identities in their final views, unless the child defines that name itself
  in loaded or registered AVPs (`dict.ErrAVPConflict`, naming the child, the
  name, both parents and both identities).

Each parent's final view includes its own ancestors and the base fallback, so
base 0 is never compared as a parent of its own, whether listed or implicit;
`inherits="0"` is valid without base.xml and does not change the order. A
single parent may shadow a base name, but that conflicts with a second parent
that still resolves the name to base, unless the child defines it itself.

The check covers names, which rules use. A code/vendor that several ancestors
define differently, for example with other flags or another type, takes the
definition of the first ancestor in breadth-first order that defines it
itself, so the order of `inherits` matters. With `inherits="16777238
16777236"` (Gx, then Rx) 3GPP-SGSN-MCC-MNC requires M and V as in Gx; with
Rx listed first it requires V and forbids M as in Rx.

Own AVP names are unique. Along one inheritance chain a nearer application may
give its own AVP an ancestor's name: Sh's User-Data 702/10415 (TS 29.329
V19.1.0 §6.3.3) shadows Cx's User-Data 606/10415 (TS 29.229 V19.1.0 §6.3.7),
and 606 still decodes in Sh by its code. A nearer definition may also rename
an inherited code/vendor, after which the old name no longer resolves.

Ro/Rf's contribution to application 3 gives Rf accounting its charging
definitions. Selections without Ro/Rf, such as Base, NASREQ, Cx and Sh, keep
the 63 base accounting AVPs.

## Transport Support

Choose a typed endpoint for `Server.ListenAndServeEndpoint` or
`sm.Client.DialEndpoint`. Diameter traffic requires TLS, DTLS or external
protection such as IPsec (RFC 6733 §13).

| Constructor | Transport | Protection and framing |
| --- | --- | --- |
| `diam.NewTLS` | TLS 1.2 or 1.3 over TCP | Mutual X.509 by default. |
| `diam.NewDTLSSCTP` | DTLS 1.2 over SCTP on Linux | Mutual X.509 by default, SCTP-AUTH and strict PPID 47. |
| `diam.NewSCTP` | Native SCTP on Linux | Explicit `diam.ExternalProtection`, native message framing and strict PPID 46 by default. |
| `diam.NewTCP` | TCP | Explicit `diam.ExternalProtection`. |

`diam.ExternalIPsec` declares protection already provided by the deployment.
Reserve `diam.AllowUnprotectedDevelopment` for isolated tests. TLS-over-SCTP
is rejected throughout the stack with `diam.ErrTLSOverSCTPUnsupported`.

Both SCTP transports preserve message boundaries through the internal
`messageConn` interface. Read the stream, PPID and unordered flag from
`Message.TransportInfo()` (RFC 6733 §2.1.1).

Native DTLS/SCTP uses `github.com/gomaja/go-dtls-sctp`. On non-Linux systems,
listen, dial and adoption fail immediately with `diam.ErrUnsupportedPlatform`.
The engine sets `SCTP_AUTH_CHUNK` for DATA and FORWARD_TSN. Set
`DTLSSCTPConfig.RequirePeerForwardTSNAuth` to require both in the peer's
AUTH list too (RFC 6083 §4.5). DTLS disables PR-SCTP and rejects attempts to
enable it. Each Diameter message, including its header, must fit in one DTLS
application record. Writes above `diam.MaxDTLSSCTPMessageBytes` (16,384 bytes)
fail before transmission with delivery status `diam.NotSent` (RFC 6083
§§1.1, 3.2, 4.1). A restart always aborts the association and retires the
connection with `diam.DTLSAssociationRestart`.

Run [the mutual DTLS example](examples/dtls_sctp/main.go) with
`go run ./examples/dtls_sctp` in a Linux container with SCTP-AUTH enabled.
It creates two temporary certificates, exchanges CER/CEA on 127.0.0.1:5868
and reports the server's connection count.

Native SCTP uses `github.com/gomaja/go-sctp` on Linux 5.0 or later. For
externally protected SCTP, partial reliability is off by default. The
`SCTPOptions.PartialReliability` opt-in applies only to `diam.NewSCTP`.
Linux answers restarts on accepted sockets using `net.sctp.prsctp_enable`.
Keep it consistent with the listener's setting.

Capabilities exchange advertises `Settings.HostIPAddresses` when configured,
otherwise the connection's resolved local addresses. Every usable SCTP source
address is retained, including loopback (RFC 6733 §5.3.5). Unspecified bind
addresses are excluded. No loopback address is invented when discovery fails.
Custom transports used with `peer.Manager` must explicitly configure
`Settings.HostIPAddresses` if their local TCP/SCTP addresses cannot be resolved;
otherwise CER/CEA construction fails and the connection closes. `sm.Client`
and `sm.StateMachine` also accept literal IP addresses from a custom
`LocalAddr.String()` value, and likewise require explicit configuration when
that value cannot supply usable IP addresses.

### Shared admission and shutdown

Create a `diam.Runtime` with `diam.NewRuntime(limits, timeouts)` and pass it
to servers, clients and peer managers that share a budget. Zero fields select
finite defaults. The runtime limits connections, handshakes, unauthenticated
peers, handlers, pending requests, write waiters and buffered and queued bytes.
Use `Server.Shutdown(ctx)` and `Manager.Shutdown(ctx, cause)` with deadlines
to drain work through bounded worker pools. Call `Runtime.Close()` last.
It stops admission and schedules any remaining transports for abort.

### Linux setup

On Rocky Linux 9, and on other RHEL 9 derivatives, SCTP is not available out
of the box. The `sctp` module ships in the `kernel-modules-extra` package,
and that package also blacklists it, because unprivileged users could
otherwise load it (see Red Hat's article 3760101). Until an administrator
enables it, SCTP sockets fail with "protocol not supported"
(`EPROTONOSUPPORT`). To enable it, install the package for the running
kernel and comment out the blacklist line:

```sh
sudo dnf install "kernel-modules-extra-$(uname -r)"
sudo sed -i 's/^blacklist sctp$/#blacklist sctp/' /etc/modprobe.d/sctp-blacklist.conf
sudo modprobe sctp
sudo sysctl -w net.sctp.auth_enable=1
```

No reboot is needed. Enable SCTP-AUTH in the network namespace where the
DTLS/SCTP endpoints run.

## Dial cancellation

`sm.Client.DialContext(ctx, network, addr, laddr)` and
`DialTLSContext(ctx, network, addr, certFile, keyFile, laddr)` bound transport
connection establishment, TLS negotiation where applicable, and the CER/CEA
exchange, including retransmissions. Cancellation aborts an unfinished SCTP
association (RFC 9260 §9.1), or closes a TCP connection,
and returns an error matching `ctx.Err()` with `errors.Is`.
After a successful return, cancelling the dial context does not affect the
connection or its watchdog. A non-nil `laddr` binds the outgoing socket,
including with `DialNetworkTLS` and `DialTLSExt`.

For SCTP, the context covers every hostname lookup in a multi-homed address,
association setup, and CER/CEA. Literal IP addresses need no DNS lookup.

```go
ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
defer cancel()
conn, err := client.DialContext(ctx, "tcp", "127.0.0.1:3868", nil)
if err != nil {
    return err
}
defer conn.Close()
```

The `DialTimeout`, `DialExt`, `DialTLSTimeout`, and `DialTLSExt`
timeouts bound transport connection establishment, and for TLS dials also bound
the synchronous TLS handshake within the same budget (returning the original TLS
handshake error if verification or negotiation fails). None of the transport
dial timeouts apply to CER/CEA. `NewConn` retains its existing handshake
behavior for connections the caller has already opened. Applications needing
to cancel establishment should use the context dial methods. Handshake callbacks
must return when their connection closes; cancellation cannot forcibly stop
application code. If the CEA handler claims the handshake state before the
cancellation path marks it cancelled, peer metadata can be stored and
`OnHandshake` can run even though the dial returns `ctx.Err()`. A CEA that loses
that state transition cannot publish metadata or invoke the callback.

At the transport layer, `diam.Server.DialContext(ctx)` and
`DialTLSContext(ctx, certFile, keyFile)` use the server's network, local address,
handler, dictionary and I/O settings. SCTP settings apply to native SCTP only.
All `DialTLS*` entry points complete TLS negotiation synchronously before
returning so `Conn.TLS()` is immediately populated and handshake failures
surface directly.

### SCTP cancellation with an unreachable peer

The optional `sctpblackhole` test removes a peer's address after it reads CER
over SCTP or a TLS ClientHello over TCP. It checks that cancellation and
deadline expiry return within 200 ms. It requires Linux, SCTP, `iproute2`, and an isolated privileged
network namespace;
it must not run on the host network. For example, using an existing image that
contains `ip`:

```sh
go test -c -tags sctpblackhole -o /tmp/diam-sm.test ./diam/sm
docker run --rm --privileged --network none \
  -v /tmp/diam-sm.test:/work/sm.test:ro \
  --entrypoint /work/sm.test YOUR_IPROUTE2_IMAGE \
  -test.run '^TestClientSCTPCancellationBlackhole$' -test.v -test.timeout 25s
rm /tmp/diam-sm.test
```

The test creates and removes its veth pair and peer namespace, and waits for
its peer process. It is excluded from the normal test suite.

## Validation

Every check that can run on a developer machine runs locally before a change
is merged:

```sh
make check
```

`scripts/check.sh` runs, in order:

- `gofmt` and whitespace checks.
- Tests on the two supported Go releases, with SCTP, for all three modules.
- Race tests.
- `go vet`, also for Linux 386, ARM, s390x and MIPS, macOS and Windows.
- `staticcheck` and `golangci-lint`.
- `govulncheck`, for vulnerabilities the code can reach and for every
  vulnerable module version required.
- The tests on Windows, through WSL interop.
- Secret detection with gitleaks, over the whole history.
- CodeQL with the security-extended and security-and-quality Go queries.

The tests open SCTP sockets, so they run in Docker containers of the official
`golang` images, each in its own network namespace; the host only needs the
`sctp` kernel module loaded. The script also needs network access, the tools
listed at its top and, for the Windows tests, WSL. `SKIP=` skips named checks
and reports them. CI runs the short test suite in a Linux container for
pull requests that change more than documentation.

Between changes, Dependabot alerts and security updates cover new advisories,
and secret scanning with push protection covers pushed secrets.

## Closing

Sending DPR or accepting a valid DPR latches Closing before disconnect effects
([RFC 6733 §5.6](https://www.rfc-editor.org/rfc/rfc6733.html#section-5.6)).
Previously admitted application/session answers still complete under their normal
correlation and generation checks. New requests and other base commands are
dropped before validation and dispatch, without hooks, replies or watchdog credit.
Valid crossed/repeated DPRs receive DPA without extending the original deadline.
A structurally valid, correlated DPA closes the transport regardless of its result.

Every transport uses one outgoing request boundary: its write call must acquire
the connection's write gate before Closing is latched. Gate acquisition registers
answer ownership under the same lock as Closing. A queued or completed request
cannot acquire ownership or publish after Closing; cancellation and request
expiry remove ownership and release queued writers.

The library's own connections enforce this boundary. A custom `diam.Conn`
keeps it when it unwraps to one (`Unwrap() diam.Conn`, which `diam.ConnAs`
follows) or exposes `PendingRequests() *diam.PendingRequests` itself.
Otherwise peer.Manager can only tell whether it selected a request for
writing before Closing, so such a request may still be written after it.

An admitted write remains likely in flight even while blocked or after an
uncertain write error, since bytes may already have left. This conservative
boundary follows
[RFC 6733 §5.4](https://www.rfc-editor.org/rfc/rfc6733.html#section-5.4)'s
"likely in flight" guidance: DPR receives 5012 when such requests await answers or
an application request handler is still running. Their matching application/session
answers remain eligible during Closing.
Frames use the normal transport writer under the gate. A failed byte-stream
write retains its cached error, preventing later frames from following an
unfinished prefix.
The initiating peer closes after either successful or unsuccessful DPA.

Closing invalidates watchdog publication, activity and credit before joining
earlier watchdog work. Disconnect deadlines are armed before that join; deadline
expiry or transport closure releases it even when a writer or callback stays
blocked.

## Logging and Tracing

### Lifecycle events and local diagnostics

Set `Observer` on a `diam.Server`, `diam.Runtime` or `peer.Config` before use.
Each owner delivers events in order on one worker. When a server and its
runtime share a comparable observer, the runtime alone delivers their
common events. This also applies to a server bound by `Manager.BindServer`.
Wrappers can implement `diam.ObserverIdentity` to return a stable, comparable
key for the sink. Plain `diam.ObserverFunc` values cannot be compared.

Capabilities completion and failure events report elapsed time in `Duration`
when the exchange start was observed. On `EventQueueFull`, `Resource` gives
the unit (queue entries or bytes), `Limit` the capacity and `Current` the
occupancy at rejection.

The queue holds 4096 events. Saturation drops new events and increments
`ObserverDrops`. An `EventObserverDropped` reports the accumulated count in
`Current` when delivery resumes. Callback panics increment `ObserverFailures`.
Shutdown seals the queue and lets the worker drain asynchronously. A blocked
callback must return for its worker to exit. Leave `Observer` nil to avoid
allocating a queue or starting a worker.

Use `Server.Stats()` for independently sampled atomic gauges and totals.
`Runtime.Stats()` describes the shared resource budgets. `Manager.Stats()`
includes peer and session counts and duplicate suppression under `Duplicates`.
For metrics, `Manager.MetricsSnapshot()` samples the same counters and
groups peers by state, transport, security kind and discovery status in one
pass without sorting peers or querying addresses.
For privileged diagnostics, `Server.Connections()`, `diam.Snapshot(conn)`
and `Manager.Peers()` include local and remote addresses. Keep these snapshots
private and avoid connection IDs, generations and peer names as metric labels.

### Structured logging

Set `LogMode` on `diam.Server` or `peer.Config` to `diam.SafeStructuredLog`
for allowlisted records. This mode is selected automatically with a typed
observer. `diam.DiagnosticLog` adds correlation IDs, stream numbers and
capacity details. Both modes exclude raw errors, panic values, stacks,
addresses, certificates and AVP contents. Repeated failures with the same
event kind and reason are logged at most once per second per event logger.
This limit leaves counters and observer delivery unchanged.

### Legacy logging

With neither option set, the existing logging contract applies. It can
include sensitive addresses, error values and panic details.

`diam.Server`, `sm.Client` and `peer.Config` each expose a `Logger *slog.Logger`.
Connection handlers use `Conn.Logger()`, which adds network and address attributes.
A nil logger resolves `slog.Default()` for each call; use
`slog.New(slog.DiscardHandler)` to discard records.

Records are synchronous: a slow `slog.Handler` slows the detecting goroutine.
Diagnostic records are emitted directly without a library report queue or sampling.
During server shutdown, new messages other than DPA are discarded without a
per-message record. A custom logging handler can inspect the retained `error`
value with `errors.As`. The `message` group contains header metadata only, never
AVPs.

Malformed messages produce Warn records before optional error handling. Each
component records its own close decision before closing; asynchronous peer
answer failures are reported by the peer manager. State-machine unsupported
requests answered with 3001/3007 are Info, unmatched answers and protocol faults
are Warn, and local failures or recovered panics are Error. Transport read
failures and close failures are Debug; bare EOF and errors wrapping
`net.ErrClosed` are quiet. A wrapped EOF still records a truncated read at Debug.
Peer event-queue overflow produces a Warn record.

### Watchdog supervision

Accepted connections opt into RFC 3539 §3.4.1 and Appendix A watchdog supervision
with `sm.Settings.EnableWatchdog` or per-peer policy via
`sm.Settings.SelectWatchdog` (`sm.WatchdogSelector`, `sm.WatchdogPeer`,
`sm.WatchdogConfig`); dialed connections use `sm.Client.EnableWatchdog` or
`sm.Client.Watchdog`. Both default to off; conforming deployments should enable
the watchdog, as [RFC 6733 §5.5.3](https://www.rfc-editor.org/rfc/rfc6733.html#section-5.5.3)
requires support for the algorithm. `SelectWatchdog` runs after CER validation
and before CEA is built or sent (including on accepted CER renewal and SCTP
restart), allowing a single listener to enable, disable, or tune Twinit, SCTP
stream, write timeout, or event callbacks per peer; returning an error, invalid
config, out-of-range SCTP stream, or panicking rejects the CER with
`DIAMETER_UNABLE_TO_COMPLY` (5012) and closes the connection without opening it.
`WatchdogInterval` is Twinit: default 30 seconds, minimum 6 seconds, with ±2
seconds of jitter on each reset. Received traffic resets Tw in `OKAY` and
`SUSPECT`; in `REOPEN`, non-DWA traffic is discarded without resetting the
recovery timer (RFC 3539 Appendix A). For a silent peer, successive expiries
send one DWR, report SUSPECT, then close at DOWN (about 84–96 seconds with the
defaults). `OnWatchdogConnEvent` identifies each accepted connection; SUSPECT
reports failover for the application to handle (RFC 6733 §5.5.4). Supervision
starts after successful CEA write and `OnHandshake`, and stops on DPR/Disconnect
when entering Closing (RFC 6733 §5.6). Supervised DWAs are consumed by the state
machine, so a user `"DWA"` route does not see them; a valid correlated rejected
DWA settles probe correlation without crediting `Pending`. After supervision
ends, late DWAs follow normal dispatch and, without a matching route, are logged
as unhandled answers.

`sm.Client.MaxConcurrentHandlers` and `MaxQueuedHandlers` configure handler
concurrency on dialed connections (`0` sequential, `> 0` bounded, `< 0`
unbounded) alongside `SCTPConfig`, `SCTPWriteTimeoutPolicy`, and `DecodeLimits`.

With positive `MaxConcurrentHandlers`, the default `sm.StateMachine` gives
application requests and answers separate pools of that many workers per
connection. Each pool queues up to `MaxQueuedHandlers` messages (default
`max(MaxConcurrentHandlers*4, 64)`). When the request queue fills, excess
requests receive `DIAMETER_TOO_BUSY` (`3004`, with E-bit when top-level
`Destination-Host` is present per RFC 6733 §§6.5, 7.1.3) or
`DIAMETER_UNABLE_TO_COMPLY` (`5012`). The bounded overload writer can drop
excess replies under write backpressure. Answer queue overflow discards the
answer without consuming `PendingRequests` ownership.

Set `sm.Settings.InlineApplicationDispatch` before `sm.New` to run admitted
application requests and answers within `StateMachine.ServeDIAM` on accepted
and dialed connections. Middleware that forwards synchronously can use
`defer` for cleanup. It runs after the callback returns or as soon as the
state machine discards the message. The state machine releases `BeginDispatch` after
admission and before the callback. Direct calls held during a handshake can
still be replayed later. Sequential and unbounded modes are unchanged.

With a positive limit, inline requests and answers share exactly
`MaxConcurrentHandlers` ordinary workers per connection, even below 16.
There is no application queue or queue-generated overload response. A frame
waiting for a worker blocks the reader, delaying later controls and answers.
Waiting synchronously for an answer or disconnect on that connection can
deadlock. Use `BeginDisconnect` and return before waiting for its result.
During `Server.Shutdown`, matched drain answers can run alongside ordinary
workers using separate capacity. `peer.New` rejects the inline setting.

Both bounded modes reserve workers for base controls (CER/CEA, DWR/DWA,
DPR/DPA). Valid DWA replies use a separate bounded writer whose queue still
depends on `MaxQueuedHandlers`. Saturating that writer closes the connection
under the required-reply failure policy. Set `Server.WriteTimeout` to bound
transport stalls, including protocol error replies that hold admission.

`StateMachine.BeginDisconnect` initiates RFC 6733 §5.4 DPR/DPA closing without
blocking, making it safe to invoke from sequential handlers. Ordered EOF
tracking ensures an already-read final DPA completes `Disconnect` before
transport EOF is observed (and preserves matched crossed-DPR replies across
peer half-close), while explicit local `Conn.Close()` wakes waiters promptly.

On connections with `diam.PendingRequests` tracking, `sm.StateMachine` enforces
RFC 6733 §§3 and 6.2.1 answer ownership by default, discarding unowned or
duplicate application (and manually routed base) answers with
`ProtocolUnexpectedMessage` before crediting watchdog health or invoking
handlers; set `sm.Settings.AllowUntrackedAnswers` to opt into legacy dispatch
of untracked answers. Locally originated control requests reserve unique
Hop-by-Hop IDs atomically under `diam.PendingRequests`
(`ReserveControlHopByHop` / `ReserveHopByHop`; colliding uncoordinated writes
are rejected with `diam.ErrDuplicateHopByHop` without closing the connection)
and End-to-End IDs via `diam.NextEndToEndID` (RFC 6733 §3 timestamp/random
initialization; deployments requiring deterministic 4-minute uniqueness across
arbitrary restarts should persist `EndToEndAllocator.State` with
`NewEndToEndAllocatorFromState` or supply `sm.Settings.EndToEnd`).
`sm.Settings.Validate` enforces RFC 6733 §5.3.5 specified IPv4/IPv6
`Host-IP-Address` values, valid `OriginHost`/`OriginRealm` syntax when set,
non-zero `Supported-Vendor-Id` (RFC 6733 §5.3.6), and valid SCTP stream ranges
(`0 <= stream < outboundStreams`, max `65534` per RFC 9260 §6.5), validating
both default and `SelectWatchdog`-selected streams against negotiated SCTP
outbound streams before sending CEA.
`smparser` types parse into a fresh state on every call (clearing stale fields
and cached application IDs on reuse) and expose `ValidateAndParse` for Diameter
version, header length bounds/alignment, command identity, flags, and base
RFC 6733 grammar validation.

After peer FIN, `DispatchDone` waits for in-flight concurrent handlers; until
they finish, the watchdog may run and report events for that departing peer.
The state machine does not reconnect; `peer.Manager` manages peer reconnection
and has its own watchdog configuration (`Timers.TwInit`, `PeerConfig.Watchdog`,
and `OnPeerEvent`), including per-peer watchdog intervals and SCTP outbound
streams validated against negotiated SCTP stream counts before opening.
`Server.WriteTimeout` (and optional `WatchdogConfig.WriteTimeout`) bounds socket
writes, including DWR; it does not bound callbacks or custom `Conn` wrappers. A
blocked DWR write delays that probe's publication without holding the observer
mutex; Disconnect/DPR latch Closing immediately, and their deadlines bound the
join of that write. Ordinary inbound dispatch can continue.
`OnWatchdogConnEvent` must return promptly and must not call `Disconnect`
synchronously or wait for any inbound message on the same connection; both can
deadlock. Connection wrappers must retain the same `diam.Conn` identity across
messages. For SCTP, the default watchdog stream 0 preserves CEA ordering.
Choosing a different stream before a post-CEA message confirms the initiator
reached I-Open can let DWR overtake CEA (RFC 6733 §2.1.1); select streams with
that establishment constraint in mind.

Use `CloseNotify` for disconnects, watchdog hooks for liveness, `OnPeerEvent` for
managed peers, and an `ALL` handler for unmatched messages. `Settings.OnHandshake`
runs once after a successful CEA write (with `Result-Code` 2001) while admission
is held; panicking or calling `runtime.Goexit` inside `OnHandshake`, `OnCER`,
`OnCEA`, `OnDWR`, or `OnDWA` aborts and closes the connection cleanly, and
rewriting a CEA `Result-Code` to a non-success value in `OnCEA` closes the
connection without publishing peer metadata or invoking `OnHandshake`.
`OnHandshake` must not wait for later messages on that connection or call
`Disconnect` for it.

Middleware should expose `Unwrap() diam.Handler`. `diam.HandlerAs` then discovers
optional accept and malformed-message handlers through the wrapper. Those calls
bypass an Unwrap-only wrapper. A wrapper that intercepts an optional method must
delegate it synchronously or take responsibility itself. `ServeDIAM` forwarding
must remain synchronous to retain message admission order. An `sm.StateMachine`
must be the server handler or beneath Unwrap wrappers to start the handshake
timeout. Opaque wrappers and mux routes still reject pre-CER traffic, but cannot
start that timeout and remain unsupported wiring.

Registrations panic for empty names, nil handlers, duplicates, and reserved
state-machine commands. Short names span applications (for example, S6a and Sh
`PUR`); use `HandleIdx` with an application ID for a specific application.

```go
srv := &diam.Server{
	Handler: mux,
	Logger:  slog.New(slog.NewJSONHandler(os.Stderr, nil)),
}
```

### OpenTelemetry

Install the optional `oteldiam` module alongside the core library:

```sh
go get github.com/gomaja/go-diameter@main github.com/gomaja/go-diameter/oteldiam@main
```

Create one `oteldiam.Instrumentation` for the runtime and its owners. Pass
`WithMeterProvider` to enable metrics. Without it, instrumentation only
traces and logs.

```go
inst, err := oteldiam.NewInstrumentation(oteldiam.WithMeterProvider(provider))
if err != nil {
    return err
}
defer inst.Close()
rt.Observer = inst.Observer()
server.Runtime = rt
unregisterRuntime, err := inst.RegisterRuntime(rt)
if err != nil {
    return err
}
defer unregisterRuntime()
unregisterServer, err := inst.RegisterServer(server)
if err != nil {
    return err
}
defer unregisterServer()
```

Install `Observer()` before starting the runtime. It records transport and
handshake outcomes, authentication failures and lifecycle spans for dialing,
handshakes and capabilities exchange. Observers from one instrumentation
share an identity, so a runtime and its servers can use the same observer
without duplicating transport events. Set `peer.Config.Observer` for peer
events and call `RegisterManager` for peer and session statistics.

Register each owner before starting it. Cumulative snapshots determine
counter totals. Event labels supply detail when they account for the full
increase between collections. DTLS record and byte histograms sample buffer
occupancy when a record limit is reached. Each registration returns an
idempotent function that stops collecting live gauges and retains the
owner's final counters. Call `Close` before shutting down the meter provider
to unregister collection and release the sources. It leaves the providers
and registered owners open.

Use `WrapHandler` or `WrapHandlerFunc` on application handlers, `Send` for
a logical outbound request including retries, and `ProtocolErrorObserver`
to count protocol errors before forwarding them to an optional callback.
For handler tracing alone, `oteldiam.NewTracer(mux)` creates
one span per message, with the Diameter application, command and result as
attributes. When the handler panics, the span ends with status Error and an
`error.type`. The panic is recorded as one `exception` log record, at
severity ERROR, carrying the span's context, through the OpenTelemetry Logs
API. It is not recorded as a span event, which the semantic conventions
deprecate ([exceptions in logs](https://opentelemetry.io/docs/specs/semconv/exceptions/exceptions-logs/),
[recording errors](https://opentelemetry.io/docs/specs/semconv/general/recording-errors/)).
The panic then continues to `diam.Server` or `peer.Manager`. `WithTracerProvider`,
`WithLoggerProvider`, and `WithMeterProvider` choose the providers; metrics
(`diameter.server.requests`, `diameter.server.request.duration`,
`diameter.client.requests`, `diameter.client.request.duration`,
`diameter.protocol.errors`) enforce strictly bounded attribute sets (known
dictionary commands or `"unknown"`, standard RFC 6733 result codes, bounded
`diameter.result_class` buckets, and normalized `error.type` categories) while
spans retain full transaction and result details. Use `WithRecordAnswerWrite(true)`
at application-handler boundaries to observe the first complete matching answer's
result code and write errors on SERVER spans (connection-owning handlers such as
`sm.StateMachine` and `peer.Manager` always receive the original `diam.Conn` to
preserve session identity), `WithExtract`/`WithInject` for trace context
propagation. `Send` clones the request before injection. Wrap the handlers
registered with `peer.Manager.HandleIdx` or `sm.StateMachine.HandleFunc` to
cover asynchronous application execution, written answers and panics.

## Peer-initiated requests

Support for server-initiated messages is mandatory in Diameter
([RFC 6733 §1](https://www.rfc-editor.org/rfc/rfc6733.html#section-1)), so a client
can receive requests on the connection it opened. `peer.Manager.HandleIdx` routes
a request a remote peer initiates to a handler, by application and command. This
S6a client accepts Cancel-Location requests:

```go
package main

import (
    "log/slog"

    "github.com/gomaja/go-diameter/diam"
    "github.com/gomaja/go-diameter/diam/avp"
    "github.com/gomaja/go-diameter/diam/datatype"
    "github.com/gomaja/go-diameter/diam/dict"
    "github.com/gomaja/go-diameter/diam/dict/s6a"
    "github.com/gomaja/go-diameter/diam/peer"
    "github.com/gomaja/go-diameter/diam/sm"
    "github.com/gomaja/go-diameter/diam/sm/smpeer"
)

func main() {
    dictionary, err := dict.New(s6a.Dictionary())
    if err != nil {
        panic(err)
    }
    const host, realm = "mme.example.org", "example.org"
    manager, err := peer.New(peer.Config{Settings: sm.Settings{
        OriginHost: host, OriginRealm: realm, Dict: dictionary,
        VendorID: 10415, ProductName: "mme",
    }})
    if err != nil {
        panic(err)
    }
    manager.HandleIdx(diam.CommandIndex{AppID: 16777251,
        Code: diam.CancelLocation, Request: true},
        diam.HandlerFunc(func(c diam.Conn, req *diam.Message) {
            remote, _ := smpeer.FromContext(c.Context())
            slog.Info("Cancel-Location", "peer_host", remote.OriginHost)
            // Complete the application's cancellation before answering.
            answer := req.Answer(diam.Success)
            if sid, err := req.FindAVP(avp.SessionID, 0); err == nil {
                answer.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, sid.Data))
            }
            // RFC 6733 §6.2 and Verified Erratum 4887: use the local origin.
            answer.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0,
                datatype.DiameterIdentity(host)))
            answer.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0,
                datatype.DiameterIdentity(realm)))
            answer.AddAVP(diam.NewAVP(avp.AuthSessionState, avp.Mbit, 0,
                datatype.Enumerated(1)))
            if _, err := answer.WriteTo(c); err != nil {
                slog.Error("Cancel-Location answer failed", "error", err)
            }
        }))
    // Add peers, then Start; or BindServer before Serve, as usual.
}
```

Register before `Start` or the bound server's `Serve`. `diam.ALL_CMD_INDEX` catches
requests no other index matches, in any advertised application. A request with no
route keeps its 3001 or 3007 answer. `HandleIdx` panics for a nil handler, a
duplicate index, an answer index, CER, DWR or DPR, and an application the Manager
does not advertise.

A request reaches a handler only after protocol validation; one with an error gets
its error answer, and one received while Closing or in the watchdog's REOPEN state
is dropped. On a discovered peer, a request outside its live lease has no route.
Manager leaves destination checks and forwarding to the application. By default
the handler sees every request, including retries with the T bit set.

To suppress inbound duplicates, set
`cfg.DuplicateSuppression = &peer.DuplicateSuppressionConfig{}` before `peer.New`.
The first request for an Origin-Host and End-to-End Identifier runs the handler
regardless of T. As elsewhere in the Manager, host names compare case-insensitively
and a trailing root dot remains significant. Matching retries wait for or replay
the answer with their own Hop-by-Hop Identifier, stream and Proxy-Info path
([RFC 6733 §3](https://www.rfc-editor.org/rfc/rfc6733.html#section-3),
[§5.5.4](https://www.rfc-editor.org/rfc/rfc6733.html#section-5.5.4) and
[§6.2](https://www.rfc-editor.org/rfc/rfc6733.html#section-6.2)).

Direct and relayed requests share answers only within one peer registration,
including its reconnects. To allow alternate relays, use `Authorize` to check
the peer and origin on every arrival and return the same trusted scope for
approved paths. The callback runs synchronously on the request worker. Return
promptly, respect `request.Context()` and never call `Manager.Close` or
`RemovePeer` synchronously from it. A denied request gets 5003. Conflicting
scopes or application content for a retained identifier get 5012 without
executing the handler again.

With suppression enabled, write one answer synchronously through the supplied
connection. Unwrapping it for writes bypasses capture. A missing or oversized
answer, or one discarded under byte pressure, leaves the identifier reserved
without a replayable result. Full entry or waiter limits trigger the normal
overload response. Running handlers stay pinned until they return.
Retention then runs for `TTL` (four minutes by default). Reusing the same
identifier during that window still counts as a retry or conflict. State is
local to the Manager and does not survive a restart.

`smpeer.FromContext(c.Context())` identifies the peer. `req.Answer` supplies the
identifiers, stream, Proxy-Info and Result-Code; the handler adds Session-Id and the
local Origin-Host and Origin-Realm
([RFC 6733 §6.2](https://www.rfc-editor.org/rfc/rfc6733.html#section-6.2),
[Verified Erratum 4887](https://errata.rfc-editor.org/eid4887/)) and writes to `c`.
That Conn behaves like the native one, whose optional interfaces `diam.ConnAs`
finds, except that:

- writing a request fails with `peer.ErrInvalidRequest` and writes nothing; use
  `Manager.Send`;
- writing after a discovered peer's lease expires fails with `peer.ErrLeaseExpired`;
- a connection-fatal write failure closes the connection (unless already closed or
  retired), while message-local `*diam.WriteError{Delivery: diam.NotSent}` rejections
  (such as `EMSGSIZE`, `diam.ErrInvalidStream`, or caller cancellation with zero
  bytes handed to the transport) leave a healthy connection open;
- `Close` ends the session at once and fails its pending requests over.

An answer from a replaced connection generation fails with
`diam.ErrConnectionRetired`, so it cannot reach a renewed connection.

### Handler concurrency and backpressure

Handlers run on Manager's per-connection bounded application executor,
independently of protocol reads and whatever `Server.MaxConcurrentHandlers` is
(dialed connections can also configure `Limits.MaxConcurrentHandlers`).
`Limits.HandlersPerConnection` (default 64) bounds how many application request
handlers run concurrently on one connection, and `Limits.ApplicationQueue`
(default `max(HandlersPerConnection*4, 64)`) bounds queued waiting requests:

- Protocol control frames (`CER`/`CEA`, `DWR`/`DWA`, `DPR`/`DPA`) and matched
  answers to `Manager.Send` keep progressing even while all application handlers
  are saturated, so a handler calling `Manager.Send` on the same connection does
  not deadlock against its own answer.
- Requests arriving when both `HandlersPerConnection` and `ApplicationQueue` are
  full receive a best-effort non-blocking overload answer: `3004 DIAMETER_TOO_BUSY`
  (E-bit set) when top-level `Destination-Host` is present ([RFC 6733 §7.1.3](https://www.rfc-editor.org/rfc/rfc6733.html#section-7.1.3)),
  or `5012 DIAMETER_UNABLE_TO_COMPLY` (E-bit clear) otherwise. An overload answer
  is dropped with a `Warn` record if the bounded overload writer queue is itself
  saturated or if a dictionary-defined command's answer grammar cannot produce a
  valid error answer (minimal grammar-free `5012` fallback applies only to custom
  commands absent from the dictionary).
- Queued requests are dropped with one Warn record if the connection closes
  explicitly; peer half-close (`CloseWrite`/FIN) lets already-queued requests
  finish before the session closes.

Independent queue and timer controls are exposed on `peer.Config` and
`peer.PeerConfig`: `Timers.Write` (defaulting to `Timers.Closing`),
`Limits.IngressQueue`, `Limits.WriteQueue` (reserving headroom for control
frames; local write-queue saturation returns `peer.ErrQueueFull` and fails over
unsent requests with `T=0` without closing healthy sessions),
`Limits.ApplicationQueue`, `Limits.ObserverQueue`, `Config.SCTPConfig`,
`Config.SCTPWriteTimeoutPolicy`, `Config.DecodeLimits`, and per-peer
`PeerConfig.Watchdog`, `ConnectTimeout`, `CERTimeout`, and `ClosingTimeout`.
Responder peers defer `R-Open`/eligibility publication until `CEA` physically
finishes writing, holding any pipelined pre-CEA messages up to `IngressQueue`
and replaying them in arrival order once `CEA` completes. Multi-endpoint peers
assign each endpoint its own connect budget and rotate across both transport
and pre-open `CER`/`CEA` failures.

### Handlers, draining, and disconnection

A DPR received while a handler is running gets DPA 5012, as described under
[Closing](#closing). A running handler can still answer during Closing while the
transport is open.

- `Manager.Drain(ctx)` enters a protocol-aware draining phase: new `Manager.Send`
  calls fail immediately with `peer.ErrDraining`, new inbound application requests
  receive best-effort overload rejections (`3004`/`5012`, subject to the bounded
  overload writer queue and answer-grammar rules above), and matched answers,
  running handlers, and watchdogs continue until all admitted application work
  finishes or `ctx` expires.
- `Manager.Shutdown(ctx, cause)` validates `cause`, drains in-flight application
  work with `Drain`, and then disconnects every peer with `DPR`.
- `Manager.Close(ctx, cause)` sends `DPR` immediately via a non-blocking shutdown
  channel (unblockable even when actor event queues are full) and waits for
  running handlers, bounded by `ctx`; a handler must not call `Close` or
  `Shutdown` synchronously. An answer written after the session closes fails.

A handler panic produces one Error record with its stack and leaves the connection
open. The request gets no answer. If a handler exits via `runtime.Goexit`, the
executor releases its slot and spawns a replacement worker for any queued work.

## DNS peer discovery

The separate [`dnsdiam`](dnsdiam) module implements RFC 6733 §5.2 discovery.
It keeps the DNS client out of the core module. It follows application and
transport S-NAPTR tags (RFC 6408), NAPTR delegation (RFC 3958), SRV priority and
weights (RFC 2782), and explicit A/AAAA lookups. Only genuine NAPTR absence
permits SRV fallback under the requested realm. Names are absolute, without
search-domain expansion; configure literal-IP nameservers or use Unix
`resolv.conf`. The pinned Codeberg client retries truncated UDP replies over
TCP and validates response correlation.

Install the discovery module alongside the core library.

```sh
go get github.com/gomaja/go-diameter@main github.com/gomaja/go-diameter/dnsdiam@main
```

Start a `peer.Manager` with its normal local settings. Supply only the profiles
authorized for the deployment. Here `tlsIdentity` and `dtlsIdentity` are
`diam.X509Config` values with client credentials and Diameter trust roots.
Include `External` only where IPsec already protects the traffic.

```go
resolver, err := dnsdiam.NewResolver(dnsdiam.DNSConfig{})
if err != nil {
    return err
}
discovery, err := dnsdiam.New(dnsdiam.Config{Resolver: resolver})
if err != nil {
    return err
}
policy := dnsdiam.Policy{
    TLS: &dnsdiam.TLSProfile{X509: tlsIdentity},
    DTLS: &dnsdiam.DTLSProfile{
        Config: diam.DTLSSCTPConfig{X509: dtlsIdentity},
        Revision: credentialRevision,
    },
    External: &dnsdiam.ExternalProtectionPolicy{Protection: diam.ExternalIPsec},
    Authorize: authorize,
    SCTPMultihome: true,
}
controller, err := dnsdiam.NewController(discovery, manager, policy)
if err != nil {
    return err
}
defer controller.Close(context.Background())
// Watch only DTLS/SCTP until cancellation or failure.
return controller.Watch(ctx, dnsdiam.Request{
    Realm: "example.net", ApplicationID: applicationID,
    Transports: []dnsdiam.Transport{dnsdiam.DTLS},
})
```

`Discover` defaults to TLS/TCP. `DialContext`, `Controller.Ensure` and
`Controller.Watch` default to the configured profiles in DTLS, TLS, then
external transport order. Use `Ensure` for a single reconciliation.
An eligible default route suppresses DNS discovery for its application.
Set `Policy.RequireExactRoute` to require an eligible route for the requested
realm before skipping discovery (RFC 6733 §5.2).
The DTLS-only watch above accepts both `diameter.dtls.sctp` (RFC 6733 §11.6)
and its `diameter.dtls` alias (§5.2). Direct dialing and managed peers use
native DTLS/SCTP on Linux. With `SCTPMultihome`, both SCTP transports try
the full address set on one port before individual addresses in
`Policy.OrderAddresses` order (RFC 9260 §11.1.1).

`NewController` and `DialContext` take immutable snapshots of the profiles.
Callbacks and signers must be safe for concurrent use. For dynamic credentials
or trust roots, supply a `Revision func() uint64` on the TLS or DTLS profile.
Change its value on rotation so the controller replaces stale sessions on
reconciliation even if DNS is unchanged.

Admission requires fresh mutual authentication for TLS and DTLS and verified
SCTP-AUTH for DTLS. `SecurityState.VerifyPeerName` checks each name along the
NAPTR/SRV chain and the final host. Origin-Host, Origin-Realm and application
support are checked before admission. The required `Authorize` callback grants
Diameter role authority independently of DNS and certificate validation
(RFC 6733 §§5.2, 13.1–13.2). `AllowRealm` and `AllowDelegation` permit explicit
exceptions to the default boundaries. Authenticated DNS requires a trusted
validating resolver.

Configured routes take precedence. Discovered leases expire at the earliest
of DNS expiry, `SecurityState.ValidUntil`, local or peer certificate expiry
and any `Policy.AuthorizationExpiry` deadline. Each application retains its
discovery ranking and can use later candidates if earlier ones are unavailable.

Unrelated `(realm, application)` bindings reconcile concurrently (bounded by
`Policy.MaxConcurrentReconciliations`, with per-key queuing before slot
acquisition), while concurrent watches on the same binding share ownership only
when the collective intersection of their transport and `RequireAuthenticated`
policies is non-empty (incompatible watches fail immediately with `ErrConflict`,
and tightening constraints withdraws incompatible bindings synchronously before
discovery starts). `Policy.TargetPeers` sets desired peer redundancy (default 2),
`Policy.OnRefresh` observes watch refresh cycles and failures via a best-effort,
ordered 256-event asynchronous queue (dropping overflow events rather than
blocking timers or `Close`). The controller reaps expired `Ensure`-only bindings
automatically. Failed refresh never extends authorization. Records with a
zero TTL are never installed. Unchanged authorized connections survive refresh, while
changed endpoint or security evidence triggers replacement. One discovered host
can share several applications within one requested realm; sharing it across
different requested realms is rejected. Closing the controller releases its
leases.

Set `Config.AllowPartialOnLimit` on direct `Discover` calls to return higher-priority
discovered candidates alongside `ErrLimit` when a later search branch exhausts
`MaxQueries` or `MaxCandidates` (cycles, depth limits, oversized responses, and
resolver saturation remain fail-closed, as do `DialContext` and `Controller`).

Without a Manager, inspect ordered `Candidate` values with `Discover`, or use
the helper that completes capability and security admission before exposing
application traffic:

```go
conn, err := discovery.DialContext(ctx, request, dnsdiam.DialConfig{
    Settings: settings, Policy: policy, Handler: applicationHandler,
})
```

The helper preserves the TLS or DTLS reference name while dialing resolved
addresses on the advertised port. It forwards dispatch concurrency, watchdog,
SCTP and decode limits to `sm.Client`. With a nil `Handler`, `sm.StateMachine`
handles unmatched requests. Expiry timers stop when dispatch completes.
The connection admits traffic only for the requested application and realm.
Write complete Diameter frames with `Message.WriteTo`. When the connection
expires, rediscover and dial again. Tests can inject the resolver, clock,
random number generator and timers. Run repository checks from the root to validate all three modules.

## Performance

Throughput depends heavily on application structure, logging, dictionary lookup
patterns, reflection use, TLS, and transport choice. The repository includes Go
benchmarks and a benchmark-capable client example:

```sh
go run github.com/gomaja/go-diameter/examples/client@main -bench
```

For realistic performance tests, avoid logging full Diameter messages in hot
paths. Pretty-printing messages is useful for debugging, but it performs
additional conversions that distort throughput measurements.

## Contributing

Keep changes small, standards-linked, and testable.

When adding or changing AVPs:

1. Update the XML source in its owning package under `diam/dict`. Base
   remains in `dict`; Credit-Control and Ro/Rf sources live in their `data`
   leaf packages and compose through `internal/charging`. A new application
   package must expose `Dictionary()` with explicit prerequisites, join the
   `all` selection, and add its source to the generator's explicit manifest.
2. Regenerate the command, application and AVP code constants:

   ```sh
   make gen_diam
   ```

3. Review the generated changes under `diam`.

For Go code changes, run the full local validation set before opening a pull
request:

```sh
go build ./...
go test ./... -count=1
go vet ./...
staticcheck ./...
golangci-lint run ./...
```

SCTP changes must also be validated on Linux with SCTP enabled. A passing macOS
or Windows run only proves unsupported-platform portability, not SCTP runtime
behavior.

## License

`go-diameter` is distributed under the BSD-style license in [LICENSE](LICENSE).
