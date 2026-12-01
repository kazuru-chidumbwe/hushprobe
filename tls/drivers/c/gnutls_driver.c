/* GnuTLS client driver. Arms: strict (gnutls_session_set_verify_cert), manual (no automatic
 * verification; the caller calls gnutls_certificate_verify_peers3 after the handshake). */
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>

#include "common.h"

int main(int argc, char **argv) {
    struct obs o;
    HUSHPROBE_ARGS(o);
    o.lib_version = gnutls_check_version(NULL);
    int strict = strcmp(arm, "strict") == 0;
    if (!strict && strcmp(arm, "manual") != 0) { fprintf(stderr, "bad arm\n"); return 2; }

    gnutls_global_init();
    gnutls_certificate_credentials_t cred;
    gnutls_certificate_allocate_credentials(&cred);
    if (gnutls_certificate_set_x509_trust_file(cred, cafile, GNUTLS_X509_FMT_PEM) < 1) { fprintf(stderr, "ca\n"); return 2; }
    gnutls_session_t s;
    gnutls_init(&s, GNUTLS_CLIENT);
    gnutls_set_default_priority(s);
    gnutls_credentials_set(s, GNUTLS_CRD_CERTIFICATE, cred);
    gnutls_server_name_set(s, GNUTLS_NAME_DNS, name, strlen(name));
    if (strict) gnutls_session_set_verify_cert(s, name, 0);
    int fd = tcp_connect(port);
    if (fd < 0) { fprintf(stderr, "connect\n"); return 2; }
    gnutls_transport_set_int(s, fd);
    gnutls_handshake_set_timeout(s, GNUTLS_DEFAULT_HANDSHAKE_TIMEOUT);

    int r;
    do { r = gnutls_handshake(s); } while (r < 0 && gnutls_error_is_fatal(r) == 0);
    if (r < 0) {
        o.returned_error = 1;
        unsigned st = strict ? gnutls_session_get_verify_cert_status(s) : 0;
        gnutls_datum_t txt = {0};
        if (st) gnutls_certificate_verification_status_print(st, GNUTLS_CRT_X509, &txt, 0);
        snprintf(o.error, sizeof o.error, "gnutls_handshake=%d %s; verify_cert_status=0x%x %s", r,
                 gnutls_strerror(r), st, txt.data ? (char *)txt.data : "");
        if (txt.data) gnutls_free(txt.data);
    } else {
        o.handshake_done = 1;
        char *d = gnutls_session_get_desc(s);
        snprintf(o.version, sizeof o.version, "%s", gnutls_protocol_get_name(gnutls_protocol_get_version(s)));
        if (d) gnutls_free(d);
        unsigned st = 0;
        int vr = gnutls_certificate_verify_peers3(s, name, &st);
        gnutls_datum_t txt = {0};
        if (vr == 0) gnutls_certificate_verification_status_print(st, GNUTLS_CRT_X509, &txt, 0);
        strcpy(o.status_name, "gnutls_certificate_verify_peers3");
        o.status_value = vr < 0 ? vr : (long)st;
        snprintf(o.status_text, sizeof o.status_text, "ret=%d status=0x%x %s", vr, st,
                 txt.data ? (char *)txt.data : (vr < 0 ? gnutls_strerror(vr) : ""));
        if (txt.data) gnutls_free(txt.data);
        o.status_signal = vr < 0 || st != 0;
        if (gnutls_record_send(s, "ping\n", 5) == 5) {
            char buf[16] = {0};
            ssize_t n;
            do { n = gnutls_record_recv(s, buf, sizeof buf - 1); } while (n == GNUTLS_E_AGAIN || n == GNUTLS_E_INTERRUPTED);
            o.app_ok = n >= 4 && strncmp(buf, "pong", 4) == 0;
        }
        gnutls_bye(s, GNUTLS_SHUT_WR);
    }
    emit(&o);
    gnutls_deinit(s);
    close(fd);
    gnutls_certificate_free_credentials(cred);
    gnutls_global_deinit();
    return 0;
}
