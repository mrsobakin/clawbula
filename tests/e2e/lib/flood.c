// flood IP PORT SECONDS LEN [SEED]: sends random UDP datagrams of LEN bytes to
// IP:PORT from one connected socket as fast as sendmmsg allows, then prints
// the rate it sent (datagrams per second). Used by the bench_flood scenario
// as an unauthenticated attacker; each process is one flow.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define BATCH 64
#define MAXLEN 1472

int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr, "usage: flood IP PORT SECONDS LEN [SEED]\n");
        return 2;
    }
    int port = atoi(argv[2]), secs = atoi(argv[3]), len = atoi(argv[4]);
    unsigned int s = (unsigned int)(argc > 5 ? atoi(argv[5]) : 1) * 2654435761u;
    if (len < 1 || len > MAXLEN) {
        fprintf(stderr, "flood: LEN must be 1..%d\n", MAXLEN);
        return 2;
    }

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { perror("socket"); return 1; }
    struct sockaddr_in dst = {0};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);
    if (inet_pton(AF_INET, argv[1], &dst.sin_addr) != 1) {
        fprintf(stderr, "flood: bad address %s\n", argv[1]);
        return 2;
    }
    if (connect(fd, (struct sockaddr *)&dst, sizeof(dst)) < 0) { perror("connect"); return 1; }

    static unsigned char bufs[BATCH][MAXLEN];
    struct iovec iov[BATCH];
    struct mmsghdr msgs[BATCH];
    memset(msgs, 0, sizeof(msgs));
    for (int i = 0; i < BATCH; i++) {
        for (int j = 0; j < len; j++) {
            s = s * 1664525u + 1013904223u;
            bufs[i][j] = (unsigned char)(s >> 24);
        }
        iov[i].iov_base = bufs[i];
        iov[i].iov_len = (size_t)len;
        msgs[i].msg_hdr.msg_iov = &iov[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
    }

    struct timespec t0, now;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    unsigned long long sent = 0;
    for (unsigned long long calls = 0;; calls++) {
        int n = sendmmsg(fd, msgs, BATCH, 0);
        if (n > 0) sent += (unsigned long long)n;
        if ((calls & 63) == 0) {
            clock_gettime(CLOCK_MONOTONIC, &now);
            double el = (double)(now.tv_sec - t0.tv_sec) + (double)(now.tv_nsec - t0.tv_nsec) * 1e-9;
            if (el >= secs) {
                printf("%.0f\n", (double)sent / el);
                return 0;
            }
        }
    }
}
