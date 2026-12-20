# Built-in native SCTP restart

The optional `linux && !386 && sctptlsrestart` tests exercise
`Server.ListenAndServe` in two privileged Docker containers on a dedicated
bridge. The server completes CER/CEA over native SCTP. Its client
sets zero-timeout SO_LINGER and is killed and reaped. Server INPUT drops ABORT.
A separate client establishes SCTP from the same source port without sending
DATA. The old generation must close, fence writes and finish dispatch.
A replacement must start on the same association. Missing SCTP fails the
explicit harness.

The runner requires Docker, Bash and Python 3. It uses
`scripts/sctp-wire/harness.sh`, the shared Dockerfile and tshark exporter.
It independently builds `sctp-wire-tools:go1.27.4` if absent and verifies it
otherwise; no sm or peer run is required first. `SCTP_WIRE_IMAGE` selects
another tag, including a fresh tag for an independent first run. Compilation,
peers and tshark use the immutable image ID recorded in the evidence.

Invoke the runner from any directory using its path. Both arguments remain
required: `source checkout` and `output directory`. There is one native SCTP scenario
and evidence goes directly into the output directory. For example, from the
repository root:

```sh
mkdir -p /path/to/scratch/temp
TMPDIR=/path/to/scratch/temp \
  bash diam/testdata/sctptlsrestart/run.sh "$PWD" /path/to/scratch/evidence
```

The runner copies source into an internal throwaway tree, mounts no host Go
cache, saves both namespace captures/logs/source hashes, joins explicit child
PIDs and removes its containers/network. Artifacts are copied out as the calling
user; privileged peers bind only the test binary. Every run uses unique
`sctp-wire-*` container/network names and a `sctp-wire-build.*` temporary
directory. Cleanup touches only resources labeled for that run. Docker CLI
configuration stays in the temporary directory. Set `TMPDIR` to choose its
location; no files are written outside that directory and the output directory.

Its tshark analyzer requires a second INIT/INIT ACK/COOKIE ECHO/COOKIE ACK,
positive receiver INPUT drop, and no DATA from the restarted client. A successful
server also must emit no stale DATA after the restart; the runner checks
client success and the killed initial client's exit 137.
The normal Linux suite also runs `TestBuiltInSCTPListenerUsesRestartAdapter`
to check native SCTP adapter placement.

RFC 9260 §5.2.4 covers association restart. Verified Erratum 7387 corrects
the restart exchange in §5.2.4.1. This test checks listener behavior. It does
not establish universal kernel ordering, queued DATA purge or application
failover policy.
