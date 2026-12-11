// How atclient_connection_read returns one reply from an atServer: without the
// prompt before it, and null terminated. The TLS socket is a script: this file
// defines every function of socket_mbedtls.c the connection uses, so the linker
// never pulls that object out of the atclient library.
#include <atclient/connection.h>
#include <atclient/connection_hooks.h>
#include <atclient/constants.h>
#include <atclient/socket.h>
#include <atlogger/atlogger.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *rx; // sent by the atServer, not yet read by the client
static size_t rx_len;
static bool srv_open;
static bool too_long; // the next reply is longer than the client holds

static void srv_send(const char *text) {
  rx = text;
  rx_len = strlen(text);
}

void atclient_tls_socket_init(struct atclient_tls_socket *socket) { (void)socket; }
void atclient_tls_socket_free(struct atclient_tls_socket *socket) { (void)socket; }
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
  srv_open = false;
  return 0;
}
int atclient_tls_socket_connect(struct atclient_tls_socket *socket, const char *host, const uint16_t port) {
  (void)socket;
  (void)host;
  (void)port;
  srv_open = true;
  srv_send("@");
  return 0;
}
int atclient_tls_socket_write(struct atclient_tls_socket *socket, const unsigned char *value, size_t value_len) {
  (void)socket;
  (void)value;
  (void)value_len;
  return 0;
}
int atclient_tls_socket_read(struct atclient_tls_socket *socket, unsigned char **value, size_t *value_len,
                             const struct atclient_socket_read_options options) {
  (void)socket;
  const char *end = memchr(rx, options.until_char, rx_len);
  if (end == NULL) {
    return ATCLIENT_SSL_TIMEOUT_EXITCODE;
  }
  size_t n = (size_t)(end - rx) + 1;
  if (too_long) {
    too_long = false;
    rx += n;
    rx_len -= n;
    return ATCLIENT_ERR_LINE_TOO_LONG;
  }
  if (value != NULL) {
    *value = malloc(n);
    if (*value == NULL) {
      return 1;
    }
    memcpy(*value, rx, n);
  }
  if (value_len != NULL) {
    *value_len = n;
  }
  rx += n;
  rx_len -= n;
  return 0;
}

static size_t post_read_recv_size = 0;
static size_t post_read_recv_len = 0;

static int post_read(atclient_connection_hook_params *params) {
  post_read_recv_size = params->recv_size;
  post_read_recv_len = params->recv_len != NULL ? *params->recv_len : 0;
  return 0;
}

static int failures = 0;

static void check(const char *what, int ok) {
  if (!ok) {
    failures++;
    fprintf(stderr, "FAILED: %s\n", what);
  }
}

int main(void) {
  atlogger_set_logging_level(ATLOGGER_LOGGING_LEVEL_NONE);
  atclient_connection conn;
  atclient_connection_init(&conn, ATCLIENT_CONNECTION_TYPE_ATSERVER);
  check("The connection connects", atclient_connection_connect(&conn, "alice.example", 6464) == 0);

  srv_send("@alice@data:hello\n");
  unsigned char *value = NULL;
  size_t value_len = 0;
  int ret = atclient_connection_read(&conn, &value, &value_len);
  check("A reply comes back without its prompt, null terminated",
        ret == 0 && value != NULL && strcmp((char *)value, "data:hello") == 0);
  check("Its length counts the null terminator", value_len == strlen("data:hello") + 1);
  free(value);

  srv_send("@alice@data:world\n");
  value = NULL;
  check("A post-read hook can be set",
        atclient_connection_hooks_enable(&conn) == 0 &&
            atclient_connection_hooks_set(&conn, ATCLIENT_CONNECTION_HOOK_TYPE_POST_READ, post_read) == 0);
  // the debug log and the post-read hook are given the reply, so they too must manage without its length
  atlogger_set_logging_level(ATLOGGER_LOGGING_LEVEL_DEBUG);
  ret = atclient_connection_read(&conn, &value, NULL);
  atlogger_set_logging_level(ATLOGGER_LOGGING_LEVEL_NONE);
  check("A reply can be read without asking for its length",
        ret == 0 && value != NULL && strcmp((char *)value, "data:world") == 0);
  check("The post-read hook is given the reply's length", post_read_recv_size == strlen("data:world") + 1);
  check("and somewhere that holds it", post_read_recv_len == strlen("data:world") + 1);
  free(value);

  srv_send("@alice@data:dropped\n@alice@data:after\n");
  too_long = true;
  value = NULL;
  check("A reply dropped as too long fails the read as too long",
        atclient_connection_read(&conn, &value, NULL) == ATCLIENT_ERR_LINE_TOO_LONG);
  check("and leaves the connection open", srv_open);
  ret = atclient_connection_read(&conn, &value, NULL);
  check("and the next reply is read whole", ret == 0 && value != NULL && strcmp((char *)value, "data:after") == 0);
  free(value);

  srv_send("@alice@data:cut sho");
  value = NULL;
  check("A read that fails otherwise fails", atclient_connection_read(&conn, &value, NULL) != 0);
  check("and closes the connection", !srv_open);

  atclient_connection_free(&conn);
  if (failures > 0) {
    fprintf(stderr, "%d checks failed\n", failures);
  }
  return failures;
}
