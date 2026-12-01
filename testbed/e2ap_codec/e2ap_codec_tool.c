/* e2ap_codec_tool — E2AP message decode / inspect / field-edit / re-encode, built on
 * FlexRIC's OWN v2_03 asn1c codec. This is a pure codec transformation utility: it reads a
 * PER-encoded E2AP message from a file, optionally sets one ProtocolIE field to a given
 * value (the asn1c codec enforces the ASN.1 range/structure constraints on re-encode), and
 * writes the re-encoded PER to an output file. It does NO networking and sends nothing — the
 * existing testbed is responsible for any transport. Useful to produce message variants for
 * reproduction of documented input-validation findings (see README; cf. ORANClaw, WiSec'26).
 *
 * Why C: asn1tools (pure Python) handles E2SM service-model payloads but cannot compile the
 * outer E2AP PDU (information-object-class containers), so the outer message must go through
 * an asn1c-generated codec. FlexRIC ships one; we reuse it (open, already built), not any
 * third-party binary.
 *
 * usage: e2ap_codec_tool <in.per> <out.per> [--set-ranfunc <int 0..4095>]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "E2AP-PDU.h"
#include "InitiatingMessage.h"
#include "RICindication.h"
#include "ProtocolIE-Field.h"
#include "asn_application.h"

static long g_set_ranfunc = -1;  /* -1 = leave unchanged */
static long g_set_ricreq = -1;   /* RICrequestID.ricRequestorID; -1 = leave unchanged */

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <in.per> <out.per> [--set-ranfunc <int>] [--set-ricreq <int>]\n", argv[0]);
        return 2;
    }
    for (int i = 3; i + 1 < argc; i++) {
        if (!strcmp(argv[i], "--set-ranfunc")) g_set_ranfunc = atol(argv[i + 1]);
        else if (!strcmp(argv[i], "--set-ricreq")) g_set_ricreq = atol(argv[i + 1]);
    }

    FILE *fp = fopen(argv[1], "rb");
    if (!fp) { perror("open in"); return 2; }
    static unsigned char buf[16384];
    size_t n = fread(buf, 1, sizeof(buf), fp);
    fclose(fp);

    E2AP_PDU_t *pdu = NULL;
    asn_dec_rval_t dr = asn_decode(NULL, ATS_ALIGNED_BASIC_PER, &asn_DEF_E2AP_PDU,
                                   (void **)&pdu, buf, n);
    if (dr.code != RC_OK) { printf("RESULT DECODE_FAILED\n"); return 1; }
    printf("decoded %zuB present=%d", n, pdu->present);
    if (pdu->present == E2AP_PDU_PR_initiatingMessage)
        printf(" procedureCode=%ld", pdu->choice.initiatingMessage->procedureCode);
    printf("\n");

    /* optional directed field edits in a RICindication's ProtocolIEs (same baseline, more
     * fields -> more codec-addressable candidates). Each field is its own IE in the list. */
    if ((g_set_ranfunc >= 0 || g_set_ricreq >= 0) && pdu->present == E2AP_PDU_PR_initiatingMessage &&
        pdu->choice.initiatingMessage->value.present == InitiatingMessage__value_PR_RICindication) {
        RICindication_t *ind = &pdu->choice.initiatingMessage->value.choice.RICindication;
        for (int i = 0; i < ind->protocolIEs.list.count; i++) {
            RICindication_IEs_t *ie = ind->protocolIEs.list.array[i];
            if (g_set_ranfunc >= 0 && ie->id == ProtocolIE_ID_id_RANfunctionID) {
                printf("set RANfunctionID %ld -> %ld\n", ie->value.choice.RANfunctionID, g_set_ranfunc);
                ie->value.choice.RANfunctionID = g_set_ranfunc;
            }
            if (g_set_ricreq >= 0 && ie->id == ProtocolIE_ID_id_RICrequestID) {
                printf("set RICrequestID.ricRequestorID %ld -> %ld\n",
                       ie->value.choice.RICrequestID.ricRequestorID, g_set_ricreq);
                ie->value.choice.RICrequestID.ricRequestorID = g_set_ricreq;
            }
        }
    }

    static unsigned char out[16384];
    asn_enc_rval_t er = asn_encode_to_buffer(NULL, ATS_ALIGNED_BASIC_PER,
                                             &asn_DEF_E2AP_PDU, pdu, out, sizeof(out));
    if (er.encoded < 0) {
        /* e.g. a value outside its ASN.1 constraint range — the codec refuses to encode it */
        printf("RESULT ENCODE_REJECTED type=%s (ASN.1 constraint)\n",
               er.failed_type ? er.failed_type->name : "?");
        return 1;
    }
    size_t outlen = (size_t)er.encoded;
    FILE *ofp = fopen(argv[2], "wb");
    if (!ofp) { perror("open out"); return 2; }
    fwrite(out, 1, outlen, ofp);
    fclose(ofp);
    printf("RESULT OK wrote=%zuB -> %s\n", outlen, argv[2]);
    return 0;
}
