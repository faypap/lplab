// Minimal PoC: perform an outbound TCP connection using io_uring's
// IORING_OP_CONNECT, i.e. WITHOUT ever calling the connect() syscall.
// Build: gcc -O2 -o io_uring_connect io_uring_connect.c -luring
// Usage: ./io_uring_connect <dst_ip> <dst_port>
#include <liburing.h>
#include <arpa/inet.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/socket.h>

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: %s <ip> <port>\n", argv[0]); return 2; }
    int port = atoi(argv[2]);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return 1; }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, argv[1], &addr.sin_addr) != 1) { fprintf(stderr, "bad ip\n"); return 2; }

    struct io_uring ring;
    if (io_uring_queue_init(8, &ring, 0) < 0) { perror("io_uring_queue_init"); return 1; }

    struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
    io_uring_prep_connect(sqe, fd, (struct sockaddr *)&addr, sizeof(addr));
    if (io_uring_submit(&ring) < 0) { perror("io_uring_submit"); return 1; }

    struct io_uring_cqe *cqe;
    if (io_uring_wait_cqe(&ring, &cqe) < 0) { perror("io_uring_wait_cqe"); return 1; }
    int res = cqe->res;
    io_uring_cqe_seen(&ring, cqe);
    io_uring_queue_exit(&ring);

    printf("io_uring connect to %s:%d issued (no connect syscall), cqe->res=%d\n",
           argv[1], port, res);
    close(fd);
    return 0;
}
