/* Dynamic loading for translated code. Unity dlopen()s system libraries (dbus, X11, GL/EGL,
 * Vulkan, ALSA/Pulse, udev) and Mono (libmonobdwgc-2.0.so). A library exists only if the
 * platform provides it (rt_plat_dlopen: Mono for Horizon, graphics/audio shims later); otherwise
 * dlopen fails with glibc's message, which Unity treats as "not installed".
 *   void    *rt_plat_dlopen(const char *name)            provider handle or 0
 *   uint64_t rt_plat_dlsym(void *h, const char *sym)      guest-callable address or 0
 *   uint8_t *rt_dl_area(void)                            256 bytes, guest-visible (dlerror text) */
#include <stdint.h>

void *rt_plat_dlopen(const char *name);
uint64_t rt_plat_dlsym(void *h, const char *sym);
uint8_t *rt_dl_area(void);
extern uint64_t IMG;
static uint64_t img_span;
static int have_err;

void rt_dl_set_image(uint64_t span) { img_span = span; }

static void set_err(const char *a, const char *b) {
    char *o = (char *)rt_dl_area();
    int n = 0;
    while (*a && n < 200) o[n++] = *a++;
    while (*b && n < 254) o[n++] = *b++;
    o[n] = 0;
    have_err = 1;
}
static const char *base(const char *p) { const char *b = p; for (; *p; p++) if (*p == '/') b = p + 1; return b; }

void *rt_dlopen(const char *name, int flags) {
    (void)flags;
    if (!name) return (void *)(uintptr_t)1;                 /* the main program */
    void *h = rt_plat_dlopen(base(name));
    if (!h) set_err(name, ": cannot open shared object file: No such file or directory");
    return h;
}
uint64_t rt_dlsym(void *h, const char *sym) {
    uint64_t a = (uintptr_t)h > 1 ? rt_plat_dlsym(h, sym) : 0;
    if (!a) set_err("undefined symbol: ", sym);
    return a;
}
int rt_dlclose(void *h) { (void)h; return 0; }
char *rt_dlerror(void) {
    if (!have_err) return 0;
    have_err = 0;
    return (char *)rt_dl_area();
}
/* Dl_info {dli_fname, dli_fbase, dli_sname, dli_saddr}: only the image itself is known */
int rt_dladdr(uint64_t addr, uint64_t *info) {
    if (addr < IMG || addr >= IMG + img_span) return 0;
    char *o = (char *)rt_dl_area() + 0xe0;
    const char *f = "/nunholy/UnityPlayer.so";
    int n = 0;
    do o[n] = f[n]; while (f[n++]);
    info[0] = (uint64_t)(uintptr_t)o; info[1] = IMG; info[2] = 0; info[3] = 0;
    return 1;
}
