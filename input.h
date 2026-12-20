#include <readpassphrase.h>
#include <string.h>
// Read from the controlling tty, never from shell history or command arguments.
static inline int prompt_secret(char *buf, size_t n) {
    if (!readpassphrase("rclone config password (hidden): ", buf, n, RPP_REQUIRE_TTY)) return 0;
    size_t len = strlen(buf);
    return len < n - 1 ? (int)len : 0;
}
static inline void clear_buffer(char *buf, size_t n) {
    volatile char *p = buf;
    while (n--) *p++ = 0;
}
