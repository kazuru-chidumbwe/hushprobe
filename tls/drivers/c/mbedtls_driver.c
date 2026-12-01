/* Mbed TLS 3.6 client driver. Arms: required (VERIFY_REQUIRED + set_hostname), nohost
 * (VERIFY_REQUIRED, no set_hostname), optional (VERIFY_OPTIONAL + set_hostname; the caller reads
 * mbedtls_ssl_get_verify_result). */
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/version.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#include "common.h"

int main(int argc, char **argv) {
    struct obs o;
    HUSHPROBE_ARGS(o);
    static char ver[32];
    mbedtls_version_get_string_full(ver);
    o.lib_version = ver;
    int nohost = strcmp(arm, "nohost") == 0, optional = strcmp(arm, "optional") == 0;
    if (!nohost && !optional && strcmp(arm, "required") != 0) { fprintf(stderr, "bad arm\n"); return 2; }

    psa_crypto_init();
    mbedtls_net_context net;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt ca;
    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_net_init(&net);
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_x509_crt_init(&ca);
    mbedtls_entropy_init(&ent);
    mbedtls_ctr_drbg_init(&drbg);
    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent, (const unsigned char *)"hushprobe", 9) != 0) return 2;
    if (mbedtls_x509_crt_parse_file(&ca, cafile) != 0) { fprintf(stderr, "ca\n"); return 2; }
    mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    mbedtls_ssl_conf_authmode(&conf, optional ? MBEDTLS_SSL_VERIFY_OPTIONAL : MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&conf, &ca, NULL);
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
    mbedtls_ssl_conf_read_timeout(&conf, 30000);
    if (mbedtls_ssl_setup(&ssl, &conf) != 0) return 2;
    if (!nohost) mbedtls_ssl_set_hostname(&ssl, name);
    char ps[8];
    snprintf(ps, sizeof ps, "%d", port);
    if (mbedtls_net_connect(&net, "127.0.0.1", ps, MBEDTLS_NET_PROTO_TCP) != 0) { fprintf(stderr, "connect\n"); return 2; }
    mbedtls_ssl_set_bio(&ssl, &net, mbedtls_net_send, NULL, mbedtls_net_recv_timeout);

    int r;
    while ((r = mbedtls_ssl_handshake(&ssl)) != 0)
        if (r != MBEDTLS_ERR_SSL_WANT_READ && r != MBEDTLS_ERR_SSL_WANT_WRITE) break;
    uint32_t flags = mbedtls_ssl_get_verify_result(&ssl);
    char info[400] = {0};
    if (flags != 0 && flags != (uint32_t)-1) mbedtls_x509_crt_verify_info(info, sizeof info, "", flags);
    if (r != 0) {
        o.returned_error = 1;
        char eb[200];
        mbedtls_strerror(r, eb, sizeof eb);
        snprintf(o.error, sizeof o.error, "mbedtls_ssl_handshake=-0x%04x %s; verify_result=0x%x %s", -r, eb, flags, info);
    } else {
        o.handshake_done = 1;
        snprintf(o.version, sizeof o.version, "%s", mbedtls_ssl_get_version(&ssl));
        strcpy(o.status_name, "mbedtls_ssl_get_verify_result");
        o.status_value = (long)flags;
        snprintf(o.status_text, sizeof o.status_text, "0x%x %s", flags, info);
        o.status_signal = flags != 0;
        int w;
        while ((w = mbedtls_ssl_write(&ssl, (const unsigned char *)"ping\n", 5)) <= 0)
            if (w != MBEDTLS_ERR_SSL_WANT_READ && w != MBEDTLS_ERR_SSL_WANT_WRITE) break;
        if (w == 5) {
            unsigned char buf[16] = {0};
            int n;
            for (;;) {
                n = mbedtls_ssl_read(&ssl, buf, sizeof buf - 1);
                if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
#ifdef MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET
                if (n == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) continue;
#endif
                break;
            }
            o.app_ok = n >= 4 && memcmp(buf, "pong", 4) == 0;
        }
        mbedtls_ssl_close_notify(&ssl);
    }
    emit(&o);
    mbedtls_net_free(&net);
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_x509_crt_free(&ca);
    return 0;
}
