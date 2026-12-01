/* OpenSSL client driver. Arms: strict (VERIFY_PEER + SSL_set1_host), nohost (VERIFY_PEER only),
 * none (VERIFY_NONE + SSL_set1_host; the caller reads SSL_get_verify_result). */
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include "common.h"

int main(int argc, char **argv) {
    struct obs o;
    HUSHPROBE_ARGS(o);
    o.lib_version = OpenSSL_version(OPENSSL_VERSION);
    int nohost = strcmp(arm, "nohost") == 0, none = strcmp(arm, "none") == 0;
    if (!nohost && !none && strcmp(arm, "strict") != 0) { fprintf(stderr, "bad arm\n"); return 2; }

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx || SSL_CTX_load_verify_locations(ctx, cafile, NULL) != 1) { fprintf(stderr, "ctx\n"); return 2; }
    SSL_CTX_set_verify(ctx, none ? SSL_VERIFY_NONE : SSL_VERIFY_PEER, NULL);
    int fd = tcp_connect(port);
    if (fd < 0) { fprintf(stderr, "connect\n"); return 2; }
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    SSL_set_tlsext_host_name(ssl, name);
    if (!nohost) SSL_set1_host(ssl, name);

    int r = SSL_connect(ssl);
    long vr = SSL_get_verify_result(ssl);
    if (r != 1) {
        o.returned_error = 1;
        unsigned long e = ERR_get_error();
        snprintf(o.error, sizeof o.error, "SSL_connect=%d SSL_get_error=%d %s; verify_result=%ld %s", r,
                 SSL_get_error(ssl, r), e ? ERR_error_string(e, NULL) : "", vr,
                 X509_verify_cert_error_string(vr));
    } else {
        o.handshake_done = 1;
        snprintf(o.version, sizeof o.version, "%s", SSL_get_version(ssl));
        strcpy(o.status_name, "SSL_get_verify_result");
        o.status_value = vr;
        snprintf(o.status_text, sizeof o.status_text, "%s", X509_verify_cert_error_string(vr));
        o.status_signal = vr != X509_V_OK;
        if (SSL_write(ssl, "ping\n", 5) == 5) {
            char buf[16] = {0};
            int n = SSL_read(ssl, buf, sizeof buf - 1);
            o.app_ok = n >= 4 && strncmp(buf, "pong", 4) == 0;
        }
        SSL_shutdown(ssl);
    }
    emit(&o);
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 0;
}
