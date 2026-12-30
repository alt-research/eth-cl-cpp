// SPDX-License-Identifier: GPL-3.0-only
// Linux wait4 charges at least the pre-exec resident set to a child. Fork
// from this small executable so the JSON benchmark driver stays out of it.
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static long long micros(struct timeval t) {
    return t.tv_sec * 1000000LL + t.tv_usec;
}

int main(int argc, char **argv) {
    struct timespec start, end;
    if (argc < 2 || clock_gettime(CLOCK_MONOTONIC, &start))
        return 2;
    pid_t child = fork();
    if (child < 0)
        return 2;
    if (!child) {
        alarm(30);
        execv(argv[1], argv + 1);
        _exit(127);
    }
    struct rusage usage;
    int status;
    pid_t done;
    do {
        done = wait4(child, &status, 0, &usage);
    } while (done < 0 && errno == EINTR);
    if (done != child || clock_gettime(CLOCK_MONOTONIC, &end) || !WIFEXITED(status))
        return 2;
    if (WEXITSTATUS(status))
        return WEXITSTATUS(status);

    long long elapsed = (end.tv_sec - start.tv_sec) * 1000000000LL + end.tv_nsec - start.tv_nsec;
    fprintf(stderr, "%lld %lld %lld %ld\n", elapsed, micros(usage.ru_utime),
            micros(usage.ru_stime), usage.ru_maxrss);
    return 0;
}
