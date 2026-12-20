/* A guest built with the NDK and PT_INTERP=/system/bin/bootstrap/linker64: what a
 * bootstrap binary looks like to the loader, with no dependency on the image's
 * executables. Prints one line per thing bionic needs from the world below it. */
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/wait.h>
#include <unistd.h>

extern void _start(void);
static __thread int tls_value = 7;
static volatile sig_atomic_t caught;

static void on_usr1(int sig) { caught = sig; }

static void *worker(void *arg) {
    tls_value = 9;
    return arg;
}

int main(int argc, char **argv) {
    int status = 0;
    pthread_t thread;
    void *joined = NULL;
    printf("pie-main argc=%d argv1=%s\n", argc, argc > 1 ? argv[1] : "");
    const char *execfn = (const char *)getauxval(AT_EXECFN);
    printf("pie-auxv entry=%d execfn=%s\n",
           getauxval(AT_ENTRY) == (unsigned long)_start, execfn ? execfn : "");
    int created = pthread_create(&thread, NULL, worker, (void *)0x5a);
    if (!created) pthread_join(thread, &joined);
    printf("pie-thread created=%d joined=%d tls=%d\n", created, joined == (void *)0x5a, tls_value);
    pid_t pid = fork();
    if (!pid) _exit(42);
    waitpid(pid, &status, 0);
    printf("pie-fork exit=%d\n", WEXITSTATUS(status));
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = on_usr1;
    sigaction(SIGUSR1, &action, NULL);
    raise(SIGUSR1);
    printf("pie-signal caught=%d\n", caught == SIGUSR1);
    return 0;
}
