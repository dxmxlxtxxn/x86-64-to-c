/* strerror with glibc's English messages (Linux errno numbering, as the translated code sees it). */
#include <stdint.h>

static const char *const msgs[] = {
    "Success", "Operation not permitted", "No such file or directory", "No such process",
    "Interrupted system call", "Input/output error", "No such device or address", "Argument list too long",
    "Exec format error", "Bad file descriptor", "No child processes", "Resource temporarily unavailable",
    "Cannot allocate memory", "Permission denied", "Bad address", "Block device required",
    "Device or resource busy", "File exists", "Invalid cross-device link", "No such device",
    "Not a directory", "Is a directory", "Invalid argument", "Too many open files in system",
    "Too many open files", "Inappropriate ioctl for device", "Text file busy", "File too large",
    "No space left on device", "Illegal seek", "Read-only file system", "Too many links",
    "Broken pipe", "Numerical argument out of domain", "Numerical result out of range",
    "Resource deadlock avoided", "File name too long", "No locks available", "Function not implemented",
    "Directory not empty", "Too many levels of symbolic links",
};
#define NMSG (int)(sizeof msgs / sizeof msgs[0])

uint8_t *rt_strerror_buf(void);    /* platform: 64 bytes, guest-visible */

/* glibc returns pointers into its own read-only table; here every message is copied into the
   guest-visible buffer so the pointer is the same whatever the platform's memory layout. */
const char *rt_strerror(int e) {
    char *b = (char *)rt_strerror_buf(), t[12];
    const char *m = e >= 0 && e < NMSG ? msgs[e] : e == 110 ? "Connection timed out" : e == 111 ? "Connection refused"
                  : e == 104 ? "Connection reset by peer" : 0;
    if (m) { int i = 0; do b[i] = m[i]; while (m[i++]); return b; }
    /* "Unknown error %d" */
    const char *p = "Unknown error ";
    int n = 0, k = 0;
    while (*p) b[n++] = *p++;
    unsigned u = e < 0 ? 0u - (unsigned)e : (unsigned)e;
    if (e < 0) b[n++] = '-';
    do t[k++] = (char)('0' + u % 10); while (u /= 10);
    while (k) b[n++] = t[--k];
    b[n] = 0;
    return b;
}
