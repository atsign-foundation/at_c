## 0.4.7

- fix: whether a connection's hooks can run is re-evaluated at every hook
  site. A hook that disabled or replaced its connection's hooks mid-call
  left the rest of that call using the freed hooks; now the call carries
  on without them, or with the new ones (#758)
- fix: a misplaced parenthesis in `atclient_atkey_to_string`'s `shared_by`
  check, found by clang-tidy. No behaviour change: both forms reduce to
  the same test on every reachable path (#756)

## 0.4.6

- fix: `atclient_tls_socket_write` returns the error when a write fails for
  good, as on a connection that has been reset. It used to try the same
  write again for ever, using a whole core (#750)
- fix: a read that fails after only the atServer's prompt fails with the
  read's own error, not `ATCLIENT_ERR_LINE_UNENDING`. A monitor read that
  times out before its first notification is an empty message again, and
  the monitor stays open (#751)

## 0.4.5

- fix: the client holds no line from the atServer longer than
  `ATCLIENT_SOCKET_READ_MAX_LEN` bytes: 10240000 by default, the most an
  atServer accepts, and settable at build time
  (`-DATCLIENT_SOCKET_READ_MAX_LEN=65536`) for a device short of memory.
  Until now a line was read whatever its length, until memory ran out. A
  longer line is read to its end and dropped, and the read fails with the
  new `ATCLIENT_ERR_LINE_TOO_LONG`: the connection is at the start of the
  next line and can still be used. A line with no end is given up on after
  four times the limit: the read fails with the new
  `ATCLIENT_ERR_LINE_UNENDING` and the connection is closed (#745)
- fix: a line there is no memory to hold is read to its end and dropped
  in the same way. The read used to fail part-way through the line, and
  the next read returned the rest of it as if it were a message
- fix: a read that fails part-way through a line, a timeout or a closed
  connection included, fails with `ATCLIENT_ERR_LINE_UNENDING`
- fix: `atclient_connection_read` returns the reply it read, without its
  prompt and null terminated, and takes a NULL `value_len` as documented
- fix: `atclient_connection_send`, `atclient_connection_read` and
  `atclient_monitor_read` close their connection when a read fails, unless
  the line was dropped as too long. A monitor read that times out before a
  line starts is still an empty message
- fix: the message of an `atclient_monitor_read` whose line could not be
  parsed can be passed to `atclient_monitor_message_free`

## 0.4.4

- build(deps): Bump MbedTLS to 3.6.8

## 0.4.3

- fix: connection hooks survive atclient_pkam_authenticate and
  atclient_cram_authenticate. Since 0.1.0 a re-authentication freed the
  hooks and left the connection pointing at them with hooks off, so no hook
  was called again; an application that reconnects from a pre-write hook
  stopped reconnecting after the first reconnect that failed, and hooks set
  before authenticating never ran (#372)
- fix: an authentication that fails after connecting closes the connection
  it opened. Left open, it was later sent the reply the attempt had stopped
  waiting for, answered a noop so atclient_is_connected said true, and each
  command read the reply to the one before it
- fix: atclient_connection_send calls the pre-write hook before checking
  that the connection is open, so a hook that reconnects can reopen a
  closed connection
- fix: a client that was connected still counts as started when a later
  connect fails. It was marked not started, and put, get, notify and
  heartbeat refuse such a client before reaching the connection, so after
  one reconnect made while the atServer was unreachable a reconnecting
  pre-write hook was never called again
- fix: atclient_connection_send returns non-zero when the reply is longer
  than the caller's buffer; it returned 0 with nothing in recv and recv_len
  unwritten
- fix: atclient_stop_atserver_connection and atclient_free release what the
  connection holds whether or not it is started or enabled

## 0.4.2

- fix: a connect that fails after the TLS socket is configured (TCP connect,
  handshake, certificate check) now releases the socket, and
  atclient_stop_atserver_connection frees an enabled connection whether or
  not it was marked started. Before, every reconnect attempt that failed
  after the first leaked the parsed CA chain, RNG and SSL contexts (tens of
  KB) and, past the TCP connect, the socket fd, so a daemon retrying through
  an outage grew without bound

## 0.4.1

- fix: at_activate onboard no longer frees an uninitialized keys struct when
  key generation fails
- fix: atclient_pkam_authenticate returns a heap-allocated err_msg (as
  documented) instead of a dangling stack pointer; wait_for_enrollment
  initializes it and retries transient failures rather than aborting
- fix: fetch_and_decrypt_key reports IV, decrypt and allocation failures
  instead of writing garbage into the atKeys file
- fix: enroll response parsing rejects missing/non-string enrollmentId and
  status rather than crashing or returning success with NULL fields
- fix: atKeys files are written with 0600 permissions (open + fchmod), so
  existing world-readable key files are tightened on rewrite
- fix: APKAM key material is zeroized before free; onboard populate-failure
  path no longer leaks the partially populated atkeys
- fix: enroll --expiry is sent to the atServer, widened to int64_t and
  validated with strtoll (rejects "10ms", empty and out-of-range values)
- fix: server-response parsing no longer treats an error reply containing
  "data:" as success; receive buffers pass their full size to
  atclient_connection_send
- fix: at_activate rejects prefix-matched commands such as "onboardfoo", and
  the missing-passcode error names the correct -s flag

## 0.4.0

- fix: atchops_rsa_encrypt takes an output-buffer-size bound (**breaking API
  change**: callers must pass ciphertext_size and may receive the written
  length via a new optional ciphertext_len out-param)

## 0.3.11

- fix: route the enroll connection through 'proxy:' root specs with from:

## 0.3.10

- feat: at_activate supports 'proxy:' root server specs (activation via 443)

## 0.3.9

- build(deps): Bump MbedTLS to 3.6.7

## 0.3.8

- build(deps): Bump MbedTLS to 3.6.6

## 0.3.7

- build(deps): Bump MbedTLS to 3.6.5

## 0.3.6

- build(deps): Bump cJSON to 1.7.19

## 0.3.5

- feat: Add Conan based SBOM creation with sbomify

## 0.3.4

- build(deps): Bump MbedTLS to 3.6.4

## 0.3.3

- fix: monitor resiliency
  - Added a new monitor message which represents an empty message after a timeout

## 0.3.2

- Fix unused include warnings in notify

## 0.3.1

- **Breaking changes** to `atclient_atkey_metadata` and `atclient_notify_params`
  - Some `int64_t` definitions were stored as `uint64_t` in the struct
  - `uint64_t` type for `notification_expiry` changed to `int64_t` since it also maps to a dart int (int64)

## 0.3.0

- **Breaking changes** to `atclient_atkey_metadata` and `atclient_notify_params`
  - `long` and `int` type changed to `int64_t` (metadata: `ttb`, `ttr`, `ttl`; notify: `latest_n`)
  - `unsigned long` type changed to `uint64_t` (notify: `notification_expiry`)

## 0.2.0

- New release to use MbedTLS 3.6.1 to resolve a bug when building NoPorts on arm64 with musl libc

## 0.1.0

- Initial MVP release

