// IWYU pragma: private
// Internal to the atclient library: how a socket provider reads one line.
#ifndef ATCLIENT_SOCKET_READ_LINE_H
#define ATCLIENT_SOCKET_READ_LINE_H
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Reads one byte from a connection
 *
 * @param ctx Whatever the provider needs to find its connection
 * @param byte Where to put the byte
 *
 * @return 1 when a byte was read, 0 when there is none yet and the read should be tried again, and any other value
 * when the read failed: atclient_socket_read_line stops, and returns that value if no byte of the line had been read,
 * or only the prompt before it, ATCLIENT_ERR_LINE_UNENDING otherwise
 */
typedef int (*atclient_socket_read_byte_fn)(void *ctx, unsigned char *byte);

/**
 * @brief Reads up to and including the next until_char, holding no more than max_len bytes
 *
 * A line longer than max_len, or one there is no memory to hold, is not returned: it is read to its until_char and
 * thrown away, so that the next read starts at the next line, and ATCLIENT_ERR_LINE_TOO_LONG is returned. A line still
 * without its until_char after ATCLIENT_SOCKET_READ_GIVE_UP_FACTOR times max_len bytes is abandoned where it stands
 * and ATCLIENT_ERR_LINE_UNENDING is returned: the connection is then part-way through a line and must be closed. A
 * read_byte failure after part of a line has been read also returns ATCLIENT_ERR_LINE_UNENDING.
 *
 * An atServer ends each reply with its prompt for an authenticated connection ("@alice@"), and the next line follows
 * that prompt whenever it comes. When read_byte fails after that prompt and nothing more, none of the next line has
 * been read: the prompt is thrown away, what read_byte failed with is returned, and the connection is at the start of
 * a line.
 *
 * @param read_byte Reads one byte from the connection
 * @param ctx Passed to read_byte
 * @param until_char The character which ends a line
 * @param max_len The longest line to return, counting its until_char
 * @param value Set to the line, which the caller must free. It is not null terminated. Left alone on failure. May be
 * NULL to read a line and throw it away
 * @param value_len Set to the length of the line, counting its until_char. Left alone on failure. May be NULL
 *
 * @return 0 on success, ATCLIENT_ERR_LINE_TOO_LONG, ATCLIENT_ERR_LINE_UNENDING, or what read_byte failed with before
 * the line started, a prompt before it or not
 */
int atclient_socket_read_line(atclient_socket_read_byte_fn read_byte, void *ctx, char until_char, size_t max_len,
                              unsigned char **value, size_t *value_len);

#ifdef __cplusplus
}
#endif
#endif
