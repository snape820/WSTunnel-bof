/*
 * wt_tls.c -- TLS client on Schannel.
 *
 * Schannel is used rather than a bundled TLS library because it is what every
 * native Windows HTTPS client uses: no third-party handshake code and no
 * unusual crypto providers loaded into the beacon process.
 *
 * The handshake follows the canonical loop (call with whatever bytes are at
 * hand, send any token it produces, wait for more unless SEC_E_OK), which
 * behaves for both TLS 1.2 and 1.3. All functions are non-blocking: the
 * caller owns the socket and feeds buffers.
 *
 * Certificate validation is done by hand after the handshake instead of
 * leaving it to InitializeSecurityContext, so that a failed check yields a
 * precise reason. No revocation fetch is attempted: upstream (rustls) does
 * none either, and a CRL or OCSP request from inside the target would be an
 * unexpected egress.
 */
#include "wt.h"

#define WT_TLS_FLAGS (ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY | \
                      ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION)

static int tls_fail(char *err, size_t err_cap, SECURITY_STATUS rc, const char *what)
{
    const char *name = NULL;

    switch (rc) {
    case SEC_E_UNTRUSTED_ROOT: name = "untrusted root"; break;
    case SEC_E_CERT_EXPIRED: name = "certificate expired"; break;
    case SEC_E_WRONG_PRINCIPAL: name = "certificate name mismatch"; break;
    case SEC_E_CERT_UNKNOWN: name = "certificate unknown"; break;
    case SEC_E_ALGORITHM_MISMATCH: name = "no common cipher suite / protocol"; break;
    case SEC_E_ILLEGAL_MESSAGE: name = "illegal message from server"; break;
    case SEC_E_MESSAGE_ALTERED: name = "message altered"; break;
    case SEC_E_INTERNAL_ERROR: name = "internal error (protocol or cipher mismatch)"; break;
    case SEC_E_INVALID_TOKEN: name = "invalid token"; break;
    case SEC_E_UNSUPPORTED_FUNCTION: name = "unsupported function"; break;
    case SEC_E_NO_CREDENTIALS: name = "no credentials"; break;
    case SEC_E_INSUFFICIENT_MEMORY: name = "out of memory"; break;
    default: break;
    }
    if (name)
        wt_snprintf(err, err_cap, "tls %s: %s (0x%08lX)", what, name, (unsigned long)rc);
    else
        wt_snprintf(err, err_cap, "tls %s: 0x%08lX", what, (unsigned long)rc);
    return -1;
}

int wt_tls_cred_init(CredHandle *cred)
{
    SCHANNEL_CRED sc;
    TimeStamp exp;

    memset(&sc, 0, sizeof sc);
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;
    if (WI(AcquireCredentialsHandleW)(NULL, UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, cred, &exp) != SEC_E_OK)
        return -1;
    return 0;
}

int wt_tls_init(wt_tls *t, CredHandle *cred, const char *server_name)
{
    memset(t, 0, sizeof *t);
    t->cred = *cred;
    t->flags = WT_TLS_FLAGS;
    return wt_utf8_to_wide(server_name, t->target, sizeof t->target / sizeof t->target[0]) < 0 ? -1 : 0;
}

void wt_tls_free(wt_tls *t)
{
    if (t->have_ctx)
        WI(DeleteSecurityContext)(&t->ctx);
    if (t->rec)
        wt_free(t->rec);
    memset(t, 0, sizeof *t);
}

int wt_tls_handshake(wt_tls *t, wt_buf *in, wt_buf *out, char *err, size_t err_cap)
{
    for (;;) {
        SecBuffer inb[2], outb[1];
        SecBufferDesc ind, outd;
        PSecBufferDesc pin = NULL;
        SECURITY_STATUS rc;
        ULONG had = (ULONG)wb_len(in), extra = 0;
        int i;

        memset(inb, 0, sizeof inb);
        memset(outb, 0, sizeof outb);
        if (had) {
            inb[0].BufferType = SECBUFFER_TOKEN;
            inb[0].pvBuffer = wb_data(in);
            inb[0].cbBuffer = had;
            inb[1].BufferType = SECBUFFER_EMPTY;
            ind.ulVersion = SECBUFFER_VERSION; ind.cBuffers = 2; ind.pBuffers = inb;
            pin = &ind;
        } else if (t->first_done) {
            return 0;   /* nothing new to offer: wait for the server's flight */
        }
        outb[0].BufferType = SECBUFFER_TOKEN;
        outd.ulVersion = SECBUFFER_VERSION; outd.cBuffers = 1; outd.pBuffers = outb;

        rc = WI(InitializeSecurityContextW)(&t->cred, t->have_ctx ? &t->ctx : NULL,
                                                t->have_ctx ? NULL : (LPWSTR)t->target, t->flags, 0,
                                                SECURITY_NATIVE_DREP, pin, 0, &t->ctx, &outd, &t->attr, &t->expiry);
        t->have_ctx = 1;
        t->first_done = 1;

        /* SEC_E_INCOMPLETE_MESSAGE needs the existing bytes plus the missing tail.
           Only a completed or continuing call reports SECBUFFER_EXTRA bytes that can
           be left behind; an incomplete call must consume nothing. */
        if (pin && rc != SEC_E_INCOMPLETE_MESSAGE) {
            for (i = 0; i < 2; i++)
                if (inb[i].BufferType == SECBUFFER_EXTRA)
                    extra = inb[i].cbBuffer;
            if (extra > had)
                extra = had;
            wb_consume(in, had - extra);
        }
        if (outb[0].pvBuffer) {
            int bad = wb_put(out, outb[0].pvBuffer, outb[0].cbBuffer) < 0;
            WI(FreeContextBuffer)(outb[0].pvBuffer);
            if (bad)
                return tls_fail(err, err_cap, SEC_E_INSUFFICIENT_MEMORY, "handshake");
        }

        if (rc == SEC_E_OK) {
            if (WI(QueryContextAttributesW)(&t->ctx, SECPKG_ATTR_STREAM_SIZES, &t->sizes) != SEC_E_OK)
                return tls_fail(err, err_cap, SEC_E_INTERNAL_ERROR, "stream sizes");
            t->rec = (unsigned char *)wt_alloc((size_t)t->sizes.cbHeader + t->sizes.cbMaximumMessage + t->sizes.cbTrailer);
            if (!t->rec)
                return tls_fail(err, err_cap, SEC_E_INSUFFICIENT_MEMORY, "handshake");
            return 1;
        }
        if (rc == SEC_I_CONTINUE_NEEDED || rc == SEC_I_INCOMPLETE_CREDENTIALS) {
            /* If it made progress on the buffer, loop for whatever is left;
               otherwise there is nothing more to do until more bytes arrive. */
            if (wb_len(in) == 0 || wb_len(in) == had)
                return 0;
            continue;
        }
        if (rc == SEC_E_INCOMPLETE_MESSAGE)
            return 0;
        return tls_fail(err, err_cap, rc, "handshake");
    }
}

int wt_tls_encrypt(wt_tls *t, const void *data, size_t len, wt_buf *out)
{
    SecBuffer b[4];
    SecBufferDesc d;
    unsigned char *rec = t->rec;
    size_t hdr = t->sizes.cbHeader;

    memcpy(rec + hdr, data, len);
    memset(b, 0, sizeof b);
    b[0].BufferType = SECBUFFER_TOKEN;          b[0].pvBuffer = rec;             b[0].cbBuffer = (ULONG)hdr;
    b[1].BufferType = SECBUFFER_DATA;           b[1].pvBuffer = rec + hdr;       b[1].cbBuffer = (ULONG)len;
    b[2].BufferType = SECBUFFER_STREAM_TRAILER; b[2].pvBuffer = rec + hdr + len; b[2].cbBuffer = t->sizes.cbTrailer;
    b[3].BufferType = SECBUFFER_EMPTY;
    d.ulVersion = SECBUFFER_VERSION; d.cBuffers = 4; d.pBuffers = b;
    if (WI(EncryptMessage)(&t->ctx, 0, &d, 0) != SEC_E_OK)
        return -1;
    /* Schannel reports the real sizes it used; emit the three parts in order. */
    if (wb_put(out, b[0].pvBuffer, b[0].cbBuffer) < 0)
        return -1;
    if (wb_put(out, b[1].pvBuffer, b[1].cbBuffer) < 0)
        return -1;
    return wb_put(out, b[2].pvBuffer, b[2].cbBuffer);
}

int wt_tls_decrypt(wt_tls *t, wt_buf *in, wt_buf *out, char *err, size_t err_cap)
{
    while (wb_len(in)) {
        SecBuffer b[4];
        SecBufferDesc d;
        SECURITY_STATUS rc;
        ULONG had = (ULONG)wb_len(in), extra = 0;
        int i;

        memset(b, 0, sizeof b);
        b[0].BufferType = SECBUFFER_DATA;
        b[0].pvBuffer = wb_data(in);
        b[0].cbBuffer = had;
        d.ulVersion = SECBUFFER_VERSION; d.cBuffers = 4; d.pBuffers = b;
        rc = WI(DecryptMessage)(&t->ctx, &d, 0, NULL);
        if (rc == SEC_E_OK) {
            /* Schannel splits the record over the array it was given: the header and
               the trailer come back as their own buffers, the plaintext is whichever
               one is SECBUFFER_DATA (in practice [1]), and what follows the record is
               SECBUFFER_EXTRA. A record carrying only TLS housekeeping has no data. */
            for (i = 0; i < 4; i++) {
                if (b[i].BufferType == SECBUFFER_DATA && b[i].cbBuffer) {
                    if (wb_put(out, b[i].pvBuffer, b[i].cbBuffer) < 0)
                        return tls_fail(err, err_cap, SEC_E_INSUFFICIENT_MEMORY, "record");
                } else if (b[i].BufferType == SECBUFFER_EXTRA) {
                    extra += b[i].cbBuffer;
                }
            }
            if (extra > had)
                extra = had;
            wb_consume(in, had - extra);
            continue;
        }
        if (rc == SEC_E_INCOMPLETE_MESSAGE)
            return 0;
        if (rc == SEC_I_CONTEXT_EXPIRED)
            return 1;   /* close_notify */
        return tls_fail(err, err_cap, rc, "record");
    }
    return 0;
}

void wt_tls_shutdown(wt_tls *t, wt_buf *out)
{
    SecBuffer inb[1], outb[1];
    SecBufferDesc ind, outd;
    DWORD type = SCHANNEL_SHUTDOWN;
    ULONG attr;
    TimeStamp exp;

    if (!t->have_ctx || !t->sizes.cbMaximumMessage)
        return;
    memset(inb, 0, sizeof inb);
    memset(outb, 0, sizeof outb);
    inb[0].BufferType = SECBUFFER_TOKEN; inb[0].pvBuffer = &type; inb[0].cbBuffer = sizeof type;
    ind.ulVersion = SECBUFFER_VERSION; ind.cBuffers = 1; ind.pBuffers = inb;
    if (WI(ApplyControlToken)(&t->ctx, &ind) != SEC_E_OK)
        return;
    outb[0].BufferType = SECBUFFER_TOKEN;
    outd.ulVersion = SECBUFFER_VERSION; outd.cBuffers = 1; outd.pBuffers = outb;
    if (WI(InitializeSecurityContextW)(NULL, &t->ctx, NULL, t->flags, 0, 0, NULL, 0, NULL, &outd, &attr, &exp) == SEC_E_OK &&
        outb[0].pvBuffer && outb[0].cbBuffer) {
        wb_put(out, outb[0].pvBuffer, outb[0].cbBuffer);
    }
    if (outb[0].pvBuffer)
        WI(FreeContextBuffer)(outb[0].pvBuffer);
}

int wt_tls_verify(wt_tls *t, const char *host, char *err, size_t err_cap)
{
    PCCERT_CONTEXT remote = NULL;
    PCCERT_CHAIN_CONTEXT chain = NULL;
    CERT_CHAIN_PARA cpara;
    SSL_EXTRA_CERT_CHAIN_POLICY_PARA spara;
    CERT_CHAIN_POLICY_PARA ppara;
    CERT_CHAIN_POLICY_STATUS pstat;
    wchar_t whost[512];
    BOOL ok;
    int ret = -1;

    if (WI(QueryContextAttributesW)(&t->ctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &remote) != SEC_E_OK || !remote) {
        wt_snprintf(err, err_cap, "tls: the server presented no certificate");
        return -1;
    }
    if (wt_utf8_to_wide(host, whost, sizeof whost / sizeof whost[0]) < 0) {
        wt_snprintf(err, err_cap, "tls: bad server name for validation");
        goto out;
    }
    memset(&cpara, 0, sizeof cpara);
    cpara.cbSize = sizeof cpara;
    /* intermediates the server sent live in the certificate's own store */
    if (!WI(CertGetCertificateChain)(NULL, remote, NULL, remote->hCertStore, &cpara,
                                         CERT_CHAIN_CACHE_END_CERT, NULL, &chain) || !chain) {
        wt_snprintf(err, err_cap, "tls: cannot build the server certificate chain (error %lu)", (unsigned long)WI(GetLastError)());
        goto out;
    }
    memset(&spara, 0, sizeof spara);
    spara.cbSize = sizeof spara;
    spara.dwAuthType = AUTHTYPE_SERVER;
    spara.pwszServerName = whost;
    memset(&ppara, 0, sizeof ppara);
    ppara.cbSize = sizeof ppara;
    ppara.pvExtraPolicyPara = &spara;
    memset(&pstat, 0, sizeof pstat);
    pstat.cbSize = sizeof pstat;
    ok = WI(CertVerifyCertificateChainPolicy)(CERT_CHAIN_POLICY_SSL, chain, &ppara, &pstat);
    if (ok && pstat.dwError == 0) {
        ret = 0;
    } else {
        DWORD e = pstat.dwError ? pstat.dwError : (DWORD)WI(GetLastError)();
        const char *why = "not trusted for this host";
        switch (e) {
        case CERT_E_UNTRUSTEDROOT: why = "root not trusted by this host (self-signed, private CA, or a public root the host lacks)"; break;
        case CERT_E_CN_NO_MATCH: why = "name does not match the certificate"; break;
        case CERT_E_EXPIRED: why = "certificate has expired"; break;
        case CERT_E_REVOKED: why = "certificate has been revoked"; break;
        case CERT_E_UNTRUSTEDCA: why = "certificate authority is not trusted"; break;
        case CERT_E_WRONG_USAGE: why = "certificate is not valid for server authentication"; break;
        default: break;
        }
        wt_snprintf(err, err_cap, "tls: certificate rejected: %s (0x%08lX)", why, (unsigned long)e);
    }
out:
    if (chain)
        WI(CertFreeCertificateChain)(chain);
    if (remote)
        WI(CertFreeCertificateContext)(remote);
    return ret;
}
