#include "atclient/socket_read_line.h"
#include "atclient/constants.h"
#include "atlogger/atlogger.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define TAG "atclient_socket_read_line"

// The buffer grows by this much at a time
#define READ_BLOCK_LEN 4096

// Whether |bytes| is an atServer's prompt for an authenticated connection, and nothing else: "@alice@"
static bool is_prompt(const unsigned char *bytes, size_t len) {
  return bytes != NULL && len >= 3 && bytes[0] == '@' && bytes[len - 1] == '@' &&
         memchr(bytes + 1, '@', len - 2) == NULL;
}

int atclient_socket_read_line(atclient_socket_read_byte_fn read_byte, void *ctx, char until_char, size_t max_len,
                              unsigned char **value, size_t *value_len) {
  unsigned char *recv = NULL;
  size_t cap = 0;        // bytes allocated to recv
  size_t len = 0;        // bytes of the line read so far: held in recv until dropping, only counted after
  bool dropping = false; // the line can't be returned: read on to its end, holding nothing
  bool no_memory = false;
  const size_t give_up_len =
      max_len > SIZE_MAX / ATCLIENT_SOCKET_READ_GIVE_UP_FACTOR ? SIZE_MAX : max_len * ATCLIENT_SOCKET_READ_GIVE_UP_FACTOR;

  for (;;) {
    unsigned char byte;
    const int ret = read_byte(ctx, &byte);
    if (ret == 0) {
      continue;
    }
    if (ret != 1) {
      // An atServer ends each reply with a prompt, which the next line then follows. A read which has only that
      // prompt has read none of the next line, and the connection is at the start of it
      const bool in_a_line = len > 0 && !(!dropping && is_prompt(recv, len));
      free(recv);
      if (in_a_line) {
        atlogger_log(TAG, ATLOGGER_LOGGING_LEVEL_ERROR,
                     "A read failed (%d) after %zu bytes of a line: the connection must be closed\n", ret, len);
        return ATCLIENT_ERR_LINE_UNENDING;
      }
      return ret;
    }

    if (!dropping && len == cap) {
      // No room for this byte: make some, unless the line is as long as it may be
      if (len >= max_len) {
        dropping = true;
      } else {
        const size_t new_cap = max_len - cap < READ_BLOCK_LEN ? max_len : cap + READ_BLOCK_LEN;
        unsigned char *temp = realloc(recv, new_cap);
        if (temp == NULL) {
          dropping = true;
          no_memory = true;
        } else {
          recv = temp;
          cap = new_cap;
        }
      }
      if (dropping) {
        free(recv);
        recv = NULL;
      }
    }

    if (!dropping) {
      recv[len++] = byte;
      if (byte == (unsigned char)until_char) {
        if (value != NULL) {
          *value = recv;
        } else {
          free(recv);
        }
        if (value_len != NULL) {
          *value_len = len;
        }
        return 0;
      }
      continue;
    }

    len++;
    if (byte == (unsigned char)until_char) {
      if (no_memory) {
        atlogger_log(TAG, ATLOGGER_LOGGING_LEVEL_ERROR, "Dropped a line of %zu bytes: no memory to hold it\n", len);
      } else {
        atlogger_log(TAG, ATLOGGER_LOGGING_LEVEL_ERROR,
                     "Dropped a line of %zu bytes: the limit is %zu (ATCLIENT_SOCKET_READ_MAX_LEN)\n", len, max_len);
      }
      return ATCLIENT_ERR_LINE_TOO_LONG;
    }
    if (len >= give_up_len) {
      atlogger_log(TAG, ATLOGGER_LOGGING_LEVEL_ERROR,
                   "Gave up on a line with no end after %zu bytes: the connection must be closed\n", len);
      return ATCLIENT_ERR_LINE_UNENDING;
    }
  }
}
