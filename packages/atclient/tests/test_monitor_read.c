// What atclient_monitor_read does when its read fails, in particular part-way
// through a line. The lines are read by the real line reader from a script of
// bytes: this file defines every function of socket_mbedtls.c the connection
// uses, so the linker never pulls that object out of the atclient library.
#include <atclient/atclient.h>
#include <atclient/connection.h>
#include <atclient/constants.h>
#include <atclient/monitor.h>
#include <atclient/socket.h>
#include <atclient/socket_read_line.h>
#include <atlogger/atlogger.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CLOSED -0x7100 // what a read of a closed connection's socket fails with

static struct {
  const char *bytes; // sent by the atServer
  size_t len;
  size_t pos;
  size_t pause_at; // the read times out once on reaching this byte
  bool paused;
  bool too_long; // the next line is longer than the client holds
  bool open;
} srv;

static void srv_send(const char *bytes, size_t pause_at) {
  srv.bytes = bytes;
  srv.len = strlen(bytes);
  srv.pos = 0;
  srv.pause_at = pause_at;
  srv.paused = false;
}

static int script_read_byte(void *ctx, unsigned char *byte) {
  (void)ctx;
  if (!srv.open) {
    return CLOSED;
  }
  if (srv.pos == srv.pause_at && !srv.paused) {
    srv.paused = true;
    return ATCLIENT_SSL_TIMEOUT_EXITCODE;
  }
  if (srv.pos == srv.len) {
    return ATCLIENT_SSL_TIMEOUT_EXITCODE;
  }
  *byte = (unsigned char)srv.bytes[srv.pos++];
  return 1;
}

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
  srv_send("@", (size_t)-1);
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
  if (srv.too_long) {
    srv.too_long = false;
    while (srv.pos < srv.len && srv.bytes[srv.pos++] != options.until_char) {
    }
    return ATCLIENT_ERR_LINE_TOO_LONG;
  }
  return atclient_socket_read_line(script_read_byte, NULL, options.until_char, ATCLIENT_SOCKET_READ_MAX_LEN, value,
                                   value_len);
}

static int failures = 0;

static void check(const char *what, int ok) {
  if (!ok) {
    failures++;
    fprintf(stderr, "FAILED: %s\n", what);
  }
}

static atclient monitor;
static atclient worker;

static int monitor_read(atclient_monitor_message *message) {
  atclient_monitor_message_init(message);
  return atclient_monitor_read(&monitor, &worker, message, NULL);
}

static bool is_data(const atclient_monitor_message *message, const char *data) {
  return message->type == ATCLIENT_MONITOR_MESSAGE_TYPE_DATA_RESPONSE && message->data_response != NULL &&
         strncmp(message->data_response, data, strlen(data)) == 0;
}

int main(void) {
  atlogger_set_logging_level(ATLOGGER_LOGGING_LEVEL_NONE);
  atclient_init(&monitor);
  atclient_init(&worker);
  atclient_monitor_message message;

  check("The monitor connects", atclient_connection_connect(&monitor.atserver_connection, "alice.example", 6464) == 0);

  srv_send("data:ok\n", 0);
  int ret = monitor_read(&message);
  check("A read that times out before a line starts is an empty message",
        ret == 0 && message.type == ATCLIENT_MONITOR_MESSAGE_TYPE_EMPTY);
  check("and leaves the connection open", srv.open);
  atclient_monitor_message_free(&message);
  ret = monitor_read(&message);
  check("and the next line is read whole", ret == 0 && is_data(&message, "ok"));
  atclient_monitor_message_free(&message);

  // What a monitor finds when it starts: the prompt which ended the last reply, and no notification yet
  srv_send("@alice@data:first\n", strlen("@alice@"));
  ret = monitor_read(&message);
  check("A read that times out after only the prompt is an empty message",
        ret == 0 && message.type == ATCLIENT_MONITOR_MESSAGE_TYPE_EMPTY);
  check("and leaves the connection open", srv.open);
  atclient_monitor_message_free(&message);
  ret = monitor_read(&message);
  check("and the line after the prompt is read whole", ret == 0 && is_data(&message, "first"));
  atclient_monitor_message_free(&message);

  const char *cut = "data:first-part-of-a-line-data:tail\n";
  srv_send(cut, strlen("data:first-part-of-a-line-"));
  ret = monitor_read(&message);
  check("A read that fails part-way through a line fails as unending",
        ret != 0 && message.type == ATCLIENT_MONITOR_ERROR_READ &&
            message.error_read.error_code == ATCLIENT_ERR_LINE_UNENDING);
  check("and closes the connection", !srv.open);
  atclient_monitor_message_free(&message);
  ret = monitor_read(&message);
  check("and the next read does not return the rest of that line",
        ret != 0 && message.type == ATCLIENT_MONITOR_ERROR_READ && !is_data(&message, "tail"));
  atclient_monitor_message_free(&message);

  check("The monitor connects again",
        atclient_connection_connect(&monitor.atserver_connection, "alice.example", 6464) == 0);
  srv_send("data:dropped\ndata:ok\n", (size_t)-1);
  srv.too_long = true;
  ret = monitor_read(&message);
  check("A line dropped as too long fails the read as too long",
        ret != 0 && message.type == ATCLIENT_MONITOR_ERROR_READ &&
            message.error_read.error_code == ATCLIENT_ERR_LINE_TOO_LONG);
  check("and leaves the connection open", srv.open);
  atclient_monitor_message_free(&message);
  ret = monitor_read(&message);
  check("and the next line is read whole", ret == 0 && is_data(&message, "ok"));
  atclient_monitor_message_free(&message);

  srv_send("a line with no colon\n", (size_t)-1);
  ret = monitor_read(&message);
  check("A line that cannot be parsed fails the read", ret != 0);
  check("and leaves no message to free", message.atserver_message == NULL);
  atclient_monitor_message_free(&message);

  atclient_free(&monitor);
  atclient_free(&worker);
  if (failures > 0) {
    fprintf(stderr, "%d checks failed\n", failures);
  }
  return failures;
}
