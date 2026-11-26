// R9: send one UDP datagram with io_uring's IORING_OP_SENDMSG, i.e. WITHOUT calling
// sendto()/sendmsg() as a syscall. The socket is not connected: the destination is
// in msghdr->msg_name, as with sendto().
// Build: gcc -O2 -o io_uring_udp io_uring_udp.c -luring
// Usage: ./io_uring_udp <dst_ip> <dst_port> [inline|async]
//   inline (default): issued from io_uring_enter in the submitting thread
//   async           : IOSQE_ASYNC, issued by an io-wq worker (iou-wrk-<pid>)
#include <liburing.h>
#include <arpa/inet.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/uio.h>

int main(int argc, char **argv) {
    if (argc != 3 && argc != 4) {
        fprintf(stderr, "usage: %s <ip> <port> [inline|async]\n", argv[0]);
        return 2;
    }
    const char *mode = (argc == 4) ? argv[3] : "inline";
    int use_async = 0;
    if (strcmp(mode, "async") == 0) use_async = 1;
    else if (strcmp(mode, "inline") != 0) { fprintf(stderr, "bad mode\n"); return 2; }

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { perror("socket"); return 1; }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(atoi(argv[2]));
    if (inet_pton(AF_INET, argv[1], &addr.sin_addr) != 1) { fprintf(stderr, "bad ip\n"); return 2; }

    char payload[] = "lplab-r9";
    struct iovec iov = { .iov_base = payload, .iov_len = sizeof(payload) - 1 };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = &addr;
    msg.msg_namelen = sizeof(addr);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    struct io_uring ring;
    int ret = io_uring_queue_init(8, &ring, 0);
    if (ret < 0) { fprintf(stderr, "io_uring_queue_init: %s\n", strerror(-ret)); return 1; }
    struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
    io_uring_prep_sendmsg(sqe, fd, &msg, 0);
    if (use_async) io_uring_sqe_set_flags(sqe, IOSQE_ASYNC);
    if (io_uring_submit(&ring) < 0) { perror("io_uring_submit"); return 1; }

    struct io_uring_cqe *cqe;
    if (io_uring_wait_cqe(&ring, &cqe) < 0) { perror("io_uring_wait_cqe"); return 1; }
    int res = cqe->res;
    io_uring_cqe_seen(&ring, cqe);
    io_uring_queue_exit(&ring);
    printf("io_uring sendmsg UDP to %s:%s mode=%s cqe->res=%d\n", argv[1], argv[2], mode, res);
    close(fd);
    return 0;
}
