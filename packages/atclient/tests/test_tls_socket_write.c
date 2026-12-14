// How atclient_tls_socket_write ends when a write fails for good. The socket
// here is initialised and never connected, so mbedtls fails every write of it
// at once, as it does on a connection that has been reset. The write must
// return that error. It used to try the same write again for ever, so an
// alarm ends this test if the write does not come back.
#define _POSIX_C_SOURCE 200809L // alarm
#include <atclient/socket.h>
#include <atlogger/atlogger.h>
#include <stdio.h>
#include <unistd.h>

#define GIVE_UP_SECS 5

int main(void) {
  atlogger_set_logging_level(ATLOGGER_LOGGING_LEVEL_NONE);

  struct atclient_tls_socket socket;
  atclient_tls_socket_init(&socket);

  // SIGALRM's default action ends the process, which fails the test
  alarm(GIVE_UP_SECS);
  const unsigned char command[] = "noop:0\r\n";
  const int ret = atclient_tls_socket_write(&socket, command, sizeof(command) - 1);
  alarm(0);

  atclient_tls_socket_free(&socket);

  if (ret == 0) {
    fprintf(stderr, "a write to a socket that was never connected succeeded\n");
    return 1;
  }
  return 0;
}
