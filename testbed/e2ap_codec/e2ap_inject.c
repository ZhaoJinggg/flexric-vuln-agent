/* e2ap_inject — send a pre-encoded E2AP PER message to the RIC over SCTP.
 *
 * Reads raw bytes from a file and sends them as a single SCTP message with
 * PPID=18 (E2AP) to the RIC's E2 port. No encoding/decoding — the codec tool
 * already produced the valid PER bytes; this is pure transport.
 *
 * usage: e2ap_inject <message.per> [host] [port]
 *   host defaults to 127.0.0.1, port to 36421.
 *
 * Exit codes: 0 = sent OK, 1 = transport error, 2 = usage/file error.
 *
 * Compile (same flags as the testbed's needs_asn path):
 *   gcc-10 -g -O0 e2ap_inject.c -o e2ap_inject -lsctp
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/sctp.h>

#define E2AP_PPID 18

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <message.per> [host] [port]\n", argv[0]);
        return 2;
    }
    const char *host = argc > 2 ? argv[2] : "127.0.0.1";
    int port = argc > 3 ? atoi(argv[3]) : 36421;

    /* Read the PER file */
    FILE *fp = fopen(argv[1], "rb");
    if (!fp) { perror("open"); return 2; }
    static unsigned char buf[65536];
    size_t n = fread(buf, 1, sizeof(buf), fp);
    fclose(fp);
    if (n == 0) { fprintf(stderr, "empty file\n"); return 2; }
    printf("INJECT read %zuB from %s\n", n, argv[1]);

    /* SCTP connect */
    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP);
    if (fd < 0) { perror("socket"); return 1; }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, host, &addr.sin_addr);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("connect");
        close(fd);
        printf("INJECT CONNECT_FAILED\n");
        return 1;
    }
    printf("INJECT connected %s:%d\n", host, port);

    /* Send */
    int ret = sctp_sendmsg(fd, buf, n, NULL, 0, htonl(E2AP_PPID), 0, 0, 0, 0);
    if (ret < 0) {
        perror("sctp_sendmsg");
        close(fd);
        printf("INJECT SEND_FAILED\n");
        return 1;
    }
    printf("INJECT SENT %d bytes\n", ret);

    /* Wait briefly for a response (or connection reset = RIC crashed) */
    usleep(2000000);
    unsigned char rbuf[4096];
    struct sctp_sndrcvinfo sinfo;
    int flags = 0;
    ret = sctp_recvmsg(fd, rbuf, sizeof(rbuf), NULL, NULL, &sinfo, &flags);
    if (ret > 0)
        printf("INJECT GOT_RESPONSE %d bytes\n", ret);
    else
        printf("INJECT NO_RESPONSE (RIC may have crashed)\n");

    close(fd);
    printf("INJECT DONE\n");
    return 0;
}
