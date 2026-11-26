// Minimal PoC: perform an outbound TCP connection using io_uring's
// IORING_OP_CONNECT, i.e. WITHOUT ever calling the connect() syscall.
// Build: gcc -O2 -o io_uring_connect io_uring_connect.c -luring
// Usage: ./io_uring_connect <dst_ip> <dst_port> [inline|async|sqpoll]
//   (no mode) : original behaviour used by R1-R4, byte-for-byte the same code path.
//   inline    : same as no mode, but prints mode/pid (for R5 attribution).
//   async     : IOSQE_ASYNC -> the request is punted to an io-wq worker thread
//               (comm "iou-wrk-<pid>") instead of being issued inline.
//   sqpoll    : IORING_SETUP_SQPOLL -> a kernel-side poller thread
//               (comm "iou-sqp-<pid>") picks up the SQE; submission does not
//               need io_uring_enter().
#include <liburing.h>
#include <arpa/inet.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/socket.h>

static int usage(const char *prog) {
    fprintf(stderr, "usage: %s <ip> <port> [inline|async|sqpoll]\n", prog);
    return 2;
}

int main(int argc, char **argv) {
    if (argc != 3 && argc != 4) return usage(argv[0]);
    int port = atoi(argv[2]);

    // Mode selection (R5). argc == 3 keeps the original R1-R4 behaviour.
    const char *mode = (argc == 4) ? argv[3] : NULL;
    int use_async = 0;
    struct io_uring_params params;
    memset(&params, 0, sizeof(params));
    if (mode) {
        if (strcmp(mode, "inline") == 0) {
            /* nothing */
        } else if (strcmp(mode, "async") == 0) {
            use_async = 1;
        } else if (strcmp(mode, "sqpoll") == 0) {
            params.flags |= IORING_SETUP_SQPOLL;
            params.sq_thread_idle = 2000;  // ms before the poller thread sleeps
        } else {
            return usage(argv[0]);
        }
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return 1; }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, argv[1], &addr.sin_addr) != 1) { fprintf(stderr, "bad ip\n"); return 2; }

    struct io_uring ring;
    if (!mode) {
        if (io_uring_queue_init(8, &ring, 0) < 0) { perror("io_uring_queue_init"); return 1; }
    } else {
        int ret = io_uring_queue_init_params(8, &ring, &params);
        if (ret < 0) { fprintf(stderr, "io_uring_queue_init_params: %s\n", strerror(-ret)); return 1; }
        fprintf(stderr, "mode=%s pid=%d\n", mode, getpid());
    }

    struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
    io_uring_prep_connect(sqe, fd, (struct sockaddr *)&addr, sizeof(addr));
    if (use_async) io_uring_sqe_set_flags(sqe, IOSQE_ASYNC);
    if (io_uring_submit(&ring) < 0) { perror("io_uring_submit"); return 1; }

    struct io_uring_cqe *cqe;
    if (io_uring_wait_cqe(&ring, &cqe) < 0) { perror("io_uring_wait_cqe"); return 1; }
    int res = cqe->res;
    io_uring_cqe_seen(&ring, cqe);
    io_uring_queue_exit(&ring);

    if (!mode)
        printf("io_uring connect to %s:%d issued (no connect syscall), cqe->res=%d\n",
               argv[1], port, res);
    else
    {
        // Ground-truth check (mode only): is the socket really connected?
        // getpeername() succeeds only on a connected socket; SO_ERROR shows a
        // pending socket error. Added after cqe->res=0 was observed for refused
        // connections (results/r7_feasibility/).
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        int connected = getpeername(fd, (struct sockaddr *)&peer, &plen) == 0;
        int so_err = 0;
        socklen_t elen = sizeof(so_err);
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &elen);
        struct sockaddr_in local;
        socklen_t llen = sizeof(local);
        int lport = getsockname(fd, (struct sockaddr *)&local, &llen) == 0 ? ntohs(local.sin_port) : -1;
        printf("io_uring connect to %s:%d issued (no connect syscall), mode=%s, cqe->res=%d peer=%s so_error=%d local=%d\n",
               argv[1], port, mode, res, connected ? "connected" : "none", so_err, lport);
    }
    close(fd);
    return 0;
}
