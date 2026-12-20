/* A guest that reports what it sees of itself, then execs itself until left runs out:
 * three real images of one process, each with an interpreter, a stack and bionic. */
#include <elf.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <unistd.h>

extern char **environ;

static long slurp(const char *path, char *out, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t n = 0;
    for (;;) {
        ssize_t r = read(fd, out + n, cap - 1 - n);
        if (r <= 0) break;
        n += (size_t)r;
    }
    close(fd);
    out[n] = 0;
    return (long)n;
}

/* The vector the kernel keeps is the loader's. This one must be the guest's. */
static int auxv_matches(void) {
    unsigned long words[128];
    int fd = open("/proc/self/auxv", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t n = read(fd, words, sizeof(words));
    close(fd);
    if (n <= 0) return 0;
    int seen = 0;
    for (size_t i = 0; i + 1 < (size_t)n / sizeof(words[0]) && words[i]; i += 2) {
        unsigned long type = words[i], value = words[i + 1];
        if (type == AT_ENTRY || type == AT_PHDR || type == AT_BASE || type == AT_EXECFN) {
            if (value != getauxval(type)) return 0;
            seen++;
        }
    }
    return seen == 4;
}

int main(int argc, char **argv) {
    static char text[8192];
    int left = argc > 1 ? atoi(argv[1]) : 0;
    printf("probe left=%d pid=%d\n", left, getpid());
    ssize_t n = readlink("/proc/self/exe", text, sizeof(text) - 1);
    text[n > 0 ? n : 0] = 0;
    printf("exe=%s\n", text);
    if (slurp("/proc/self/comm", text, sizeof(text)) > 0) printf("comm=%s", text);
    long size = slurp("/proc/self/cmdline", text, sizeof(text));
    for (long i = 0; i < size; i++) if (!text[i]) text[i] = '|';
    printf("cmdline=%s\n", text);
    printf("auxv=%d execfn=%s\n", auxv_matches(), (const char *)getauxval(AT_EXECFN));
    printf("aux-uid=%lu secure=%lu\n", getauxval(AT_UID), getauxval(AT_SECURE));
    size = slurp("/proc/self/environ", text, sizeof(text));
    printf("environ=%d\n", size > 0 && !strstr(text, "APPOS"));
    fflush(stdout);
    if (left > 0) {
        char next[16];
        snprintf(next, sizeof(next), "%d", left - 1);
        char *args[] = {argv[0], next, NULL};
        /* The last hop goes through the name every image has for itself. */
        execve(left == 1 ? "/proc/self/exe" : argv[0], args, environ);
        perror("execve");
        return 1;
    }
    /* What a process does to its name lands where the kernel reads it. */
    if (argc > 1) argv[1][0] = 'Z';
    size = slurp("/proc/self/cmdline", text, sizeof(text));
    for (long i = 0; i < size; i++) if (!text[i]) text[i] = '|';
    printf("retitled=%s\n", text);
    return 0;
}
