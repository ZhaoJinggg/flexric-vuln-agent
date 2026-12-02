/* e2ap_xer_tool — PER <-> XER(XML) bridge for the outer E2AP PDU.
 *
 * Decode an aligned-PER E2AP message to XER(XML) so ANY field is visible and editable
 * as text, then re-encode edited XML back to aligned PER (the codec enforces every ASN.1
 * constraint, so an out-of-range edit is REJECTED rather than producing an invalid wire
 * message). This is the generic ("arbitrary field") equivalent of ORANClaw's binary<->JSON,
 * built on the OPEN velichkov/asn1c codec (aligned PER + XER), not a commercial compiler.
 *
 * usage:
 *   e2ap_xer_tool --to-xer <in.per>  <out.xml>   # PER -> XML (dump all fields)
 *   e2ap_xer_tool --to-per <in.xml>  <out.per>   # edited XML -> PER (constraint-checked)
 *
 * stdout markers (parsed by codec.py): RESULT OK | DECODE_FAIL | ENCODE_REJECTED
 * Exit: 0 ok, 1 transform error, 2 usage.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "E2AP-PDU.h"
#include "asn_application.h"
#include "per_encoder.h"
#include "xer_encoder.h"
#include "xer_decoder.h"

static FILE *g_out;
static int file_sink(const void *b, size_t n, void *key) {
    (void)key; return (fwrite(b, 1, n, g_out) == n) ? 0 : -1;
}

static unsigned char *read_all(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror("open"); return NULL; }
    static unsigned char buf[262144];
    size_t n = fread(buf, 1, sizeof buf, f); fclose(f);
    *len = n;
    unsigned char *p = malloc(n ? n : 1);
    memcpy(p, buf, n); return p;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s --to-xer|--to-per <in> <out>\n", argv[0]);
        return 2;
    }
    const char *mode = argv[1], *inpath = argv[2], *outpath = argv[3];
    size_t inlen = 0;
    unsigned char *in = read_all(inpath, &inlen);
    if (!in) return 2;
    E2AP_PDU_t *pdu = 0;

    if (strcmp(mode, "--to-xer") == 0) {
        asn_dec_rval_t rv = asn_decode(0, ATS_ALIGNED_BASIC_PER, &asn_DEF_E2AP_PDU,
                                       (void **)&pdu, in, inlen);
        if (rv.code != RC_OK) { printf("DECODE_FAIL code=%d consumed=%zu\n", rv.code, rv.consumed); return 1; }
        g_out = fopen(outpath, "wb");
        if (!g_out) { perror("out"); return 1; }
        asn_enc_rval_t xe = xer_encode(&asn_DEF_E2AP_PDU, pdu, XER_F_BASIC, file_sink, 0);
        fclose(g_out);
        if (xe.encoded < 0) { printf("ENCODE_FAIL type=xer\n"); return 1; }
        printf("RESULT OK mode=to-xer in=%zuB -> %s\n", inlen, outpath);
        return 0;
    }

    if (strcmp(mode, "--to-per") == 0) {
        asn_dec_rval_t xr = xer_decode(0, &asn_DEF_E2AP_PDU, (void **)&pdu, in, inlen);
        if (xr.code != RC_OK) { printf("DECODE_FAIL type=xer code=%d consumed=%zu\n", xr.code, xr.consumed); return 1; }
        void *out = 0;
        ssize_t nbytes = aper_encode_to_new_buffer(&asn_DEF_E2AP_PDU, 0, pdu, &out);
        if (nbytes < 0) { printf("ENCODE_REJECTED type=value (ASN.1 constraint)\n"); return 1; }
        FILE *of = fopen(outpath, "wb");
        if (!of) { perror("out"); return 1; }
        fwrite(out, 1, (size_t)nbytes, of); fclose(of); free(out);
        printf("RESULT OK mode=to-per -> %s wrote=%zdB\n", outpath, nbytes);
        return 0;
    }

    fprintf(stderr, "unknown mode %s\n", mode);
    return 2;
}
