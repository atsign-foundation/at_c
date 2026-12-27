// What happens when a hook enables or disables hooks in the middle of the
// operation that is running it. try_hooks used to be computed once, before
// the first hook of an operation, so a pre_write hook that disabled hooks
// left the post_write check reading through the freed, NULL ctx->hooks: the
// crash in #757. Hooks availability is now re-evaluated at every hook site.
//
// The connection runs for real. Only the TLS socket is replaced by the stubs
// below: this file defines every socket function the linked objects reference,
// so the linker never pulls socket_mbedtls.o out of the atclient library.
#include <atclient/connection.h>
#include <atclient/connection_hooks.h>
#include <atclient/socket.h>
#include <atlogger/atlogger.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ---------------------------------------------------------------------------
// The scripted socket: connects, greets with the '@' banner, accepts writes
// ---------------------------------------------------------------------------

static struct {
  char rx[64];
  size_t rx_len;
  bool open;
} srv;

void atclient_tls_socket_init(struct atclient_tls_socket *socket) { (void)socket; }
void atclient_tls_socket_free(struct atclient_tls_socket *socket) {
  (void)socket;
  srv.open = false;
}
void atclient_tls_socket_set_read_timeout(struct atclient_tls_socket *socket, const int timeout_ms) {
  (void)socket;
  (void)timeout_ms;
}
int atclient_tls_socket_configure(struct atclient_tls_socket *socket, unsigned char *ca_pem, size_t ca_pem_len) {
  (void)socket;
  (void)ca_pem;
  (void)ca_pem_len;
  return 0;
}
int atclient_tls_socket_disconnect(struct atclient_tls_socket *socket) {
  (void)socket;
  srv.open = false;
  return 0;
}
int atclient_tls_socket_connect(struct atclient_tls_socket *socket, const char *host, const uint16_t port) {
  (void)socket;
  (void)host;
  (void)port;
  srv.open = true;
  srv.rx[0] = '@';
  srv.rx_len = 1;
  return 0;
}
int atclient_tls_socket_write(struct atclient_tls_socket *socket, const unsigned char *value, size_t value_len) {
  (void)socket;
  (void)value;
  (void)value_len;
  if (!srv.open) {
    return 1;
  }
  const char *reply = "data:ok\n@";
  if (srv.rx_len + strlen(reply) <= sizeof(srv.rx)) {
    memcpy(srv.rx + srv.rx_len, reply, strlen(reply));
    srv.rx_len += strlen(reply);
  }
  return 0;
}
int atclient_tls_socket_read(struct atclient_tls_socket *socket, unsigned char **value, size_t *value_len,
                             const struct atclient_socket_read_options options) {
  (void)socket;
  if (!srv.open) {
    return 1;
  }
  char *end = memchr(srv.rx, options.until_char, srv.rx_len);
  if (end == NULL) {
    return 1;
  }
  size_t n = (size_t)(end - srv.rx) + 1;
  if (value != NULL) {
    *value = malloc(n);
    if (*value == NULL) {
      return 1;
    }
    memcpy(*value, srv.rx, n);
  }
  if (value_len != NULL) {
    *value_len = n;
  }
  memmove(srv.rx, srv.rx + n, srv.rx_len - n);
  srv.rx_len -= n;
  return 0;
}
// ---------------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------------

static int failures = 0;

static void check(bool ok, const char *what) {
  if (!ok) {
    printf("FAIL: %s\n", what);
    failures++;
  } else {
    printf("ok: %s\n", what);
  }
}

static atclient_connection conn;
static int post_write_calls = 0;

static int post_write_hook(atclient_connection_hook_params *params) {
  (void)params;
  post_write_calls++;
  return 0;
}

// A hook done with its work: switches hooks off and lets the write continue
static int disabling_pre_write_hook(atclient_connection_hook_params *params) {
  (void)params;
  atclient_connection_hooks_disable(&conn);
  return 0;
}

// A hook that hands over: replaces the hooks mid-call with a post_write one
static int replacing_pre_write_hook(atclient_connection_hook_params *params) {
  (void)params;
  atclient_connection_hooks_disable(&conn);
  if (atclient_connection_hooks_enable(&conn) != 0) {
    return 1;
  }
  return atclient_connection_hooks_set(&conn, ATCLIENT_CONNECTION_HOOK_TYPE_POST_WRITE, post_write_hook);
}

static int write_line(void) {
  const char *line = "noop:0\r\n";
  return atclient_connection_write(&conn, (const unsigned char *)line, strlen(line));
}

int main(void) {
  atlogger_set_logging_level(ATLOGGER_LOGGING_LEVEL_INFO);

  atclient_connection_init(&conn, ATCLIENT_CONNECTION_TYPE_ATSERVER);
  if (atclient_connection_connect(&conn, "alice.example", 6464) != 0) {
    printf("FAIL: test setup\n");
    return 1;
  }

  // Install a pre_write hook that disables hooks
  int ret = atclient_connection_hooks_enable(&conn);
  if (ret == 0) {
    ret = atclient_connection_hooks_set(&conn, ATCLIENT_CONNECTION_HOOK_TYPE_PRE_WRITE, disabling_pre_write_hook);
  }
  if (ret != 0) {
    printf("FAIL: test setup (hooks)\n");
    return 1;
  }

  // A pre_write hook that disables hooks and returns 0: the write finishes,
  // and the post_write check does not read through the freed hooks
  check(write_line() == 0, "write succeeds after its pre_write hook disabled hooks");
  check(conn.hooks == NULL, "hooks are gone after the hook disabled them");
  check(!atclient_connection_hooks_is_enabled(&conn), "hooks are off after the hook disabled them");

  // A write with no hooks at all still works
  check(write_line() == 0, "write succeeds with hooks off");

  // A pre_write hook that replaces the hooks mid-call: the post_write hook it
  // installed is picked up by the same write
  ret = atclient_connection_hooks_enable(&conn);
  if (ret == 0) {
    ret = atclient_connection_hooks_set(&conn, ATCLIENT_CONNECTION_HOOK_TYPE_PRE_WRITE, replacing_pre_write_hook);
  }
  if (ret != 0) {
    printf("FAIL: test setup (replacing hooks)\n");
    return 1;
  }
  check(write_line() == 0, "write succeeds after its pre_write hook replaced the hooks");
  check(post_write_calls == 1, "the post_write hook installed mid-call ran");

  // send, where the reconnect hooks live, has four more hook sites after its
  // pre_write hook: post_write, pre_read and post_read all survive a hook
  // that disables hooks
  ret = atclient_connection_hooks_enable(&conn);
  if (ret == 0) {
    ret = atclient_connection_hooks_set(&conn, ATCLIENT_CONNECTION_HOOK_TYPE_PRE_WRITE, disabling_pre_write_hook);
  }
  if (ret != 0) {
    printf("FAIL: test setup (send hooks)\n");
    return 1;
  }
  unsigned char recv[64];
  size_t recv_len = 0;
  memset(recv, 0, sizeof(recv));
  check(atclient_connection_send(&conn, (const unsigned char *)"noop:0\r\n", 8, recv, sizeof(recv), &recv_len) == 0,
        "send succeeds after its pre_write hook disabled hooks");
  check(conn.hooks == NULL, "hooks are gone after send's hook disabled them");

  atclient_connection_disconnect(&conn);
  atclient_connection_free(&conn);

  if (failures > 0) {
    printf("%d check(s) failed\n", failures);
    return 1;
  }
  printf("all checks passed\n");
  return 0;
}
