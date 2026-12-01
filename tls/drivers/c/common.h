/* Shared output for the C drivers: one JSON object on stdout (tls/DESIGN.md, Observations). */
#ifndef HUSHPROBE_TLS_COMMON_H
#define HUSHPROBE_TLS_COMMON_H

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

struct obs {
    const char *arm;
    const char *lib_version;
    int returned_error;
    char error[512];
    int handshake_done;
    int status_signal;
    char status_name[64];
    long status_value;
    char status_text[512];
    int app_ok;
    char version[32];
};

static void json_str(FILE *f, const char *s) {
    fputc('"', f);
    for (; s && *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { fputc('\\', f); fputc(c, f); }
        else if (c < 0x20) fprintf(f, "\\u%04x", c);
        else fputc(c, f);
    }
    fputc('"', f);
}

static void emit(const struct obs *o) {
    printf("{\"arm\":"); json_str(stdout, o->arm);
    printf(",\"lib_version\":"); json_str(stdout, o->lib_version);
    printf(",\"returned_error\":%s", o->returned_error ? "true" : "false");
    printf(",\"error\":"); json_str(stdout, o->error);
    printf(",\"handshake_done\":%s", o->handshake_done ? "true" : "false");
    printf(",\"status_signal\":%s", o->status_signal ? "true" : "false");
    printf(",\"status\":{");
    if (o->status_name[0]) {
        json_str(stdout, o->status_name);
        printf(":{\"value\":%ld,\"text\":", o->status_value);
        json_str(stdout, o->status_text);
        printf("}");
    }
    printf("},\"app_ok\":%s", o->app_ok ? "true" : "false");
    printf(",\"version\":"); json_str(stdout, o->version);
    printf("}\n");
    fflush(stdout);
}

static int tcp_connect(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((unsigned short)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    struct timeval tv = {30, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) { close(fd); return -1; }
    return fd;
}

/* argv: ARM PORT NAME CAFILE */
#define HUSHPROBE_ARGS(o)                                                            \
    if (argc != 5) { fprintf(stderr, "usage: %s ARM PORT NAME CAFILE\n", argv[0]); return 2; } \
    const char *arm = argv[1]; int port = atoi(argv[2]);                       \
    const char *name = argv[3]; const char *cafile = argv[4];                  \
    memset(&(o), 0, sizeof(o)); (o).arm = arm;

#endif
