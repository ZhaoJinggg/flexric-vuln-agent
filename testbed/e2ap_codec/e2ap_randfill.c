/* e2ap_randfill — synthesize valid benign E2AP baselines with NO packet capture and NO
 * hand-written constructors, using the codec's own asn_random_fill: fill a random but
 * CONSTRAINT-VALID E2AP_PDU, keep one per (procedureCode, present) so every message type a
 * benign session would carry gets a seed the XER bridge can edit. Only the structure matters
 * for XER editing (the attack field is overwritten), so random field values are fine.
 *
 * usage: e2ap_randfill <out_dir> [tries]
 *   writes <out_dir>/synth_pc<PC>_<init|succ|unsucc>.per for each type produced.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "E2AP-PDU.h"
#include "InitiatingMessage.h"
#include "SuccessfulOutcome.h"
#include "UnsuccessfulOutcome.h"
#include "asn_application.h"
#include "asn_random_fill.h"
#include "per_encoder.h"

static long procedure_code(const E2AP_PDU_t *pdu, const char **pres) {
    switch (pdu->present) {
        case E2AP_PDU_PR_initiatingMessage:
            *pres = "init";  return pdu->choice.initiatingMessage->procedureCode;
        case E2AP_PDU_PR_successfulOutcome:
            *pres = "succ";  return pdu->choice.successfulOutcome->procedureCode;
        case E2AP_PDU_PR_unsuccessfulOutcome:
            *pres = "unsucc"; return pdu->choice.unsuccessfulOutcome->procedureCode;
        default: *pres = "none"; return -1;
    }
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <out_dir> [tries]\n", argv[0]); return 2; }
    const char *dir = argv[1];
    int tries = argc > 2 ? atoi(argv[2]) : 4000;
    srandom(1);  /* deterministic baselines across runs */

    char seen[4096] = {0};  /* key = pc*8 + present-index, dedup */
    int saved = 0;
    for (int i = 0; i < tries; i++) {
        E2AP_PDU_t *pdu = 0;
        int rc = asn_random_fill(&asn_DEF_E2AP_PDU, (void **)&pdu, 16);
        if (rc != 0 || !pdu) { if (pdu) ASN_STRUCT_FREE(asn_DEF_E2AP_PDU, pdu); continue; }

        const char *pres; long pc = procedure_code(pdu, &pres);
        int pidx = pres[0]=='i'?0 : pres[0]=='s'?1 : 2;
        int key = (int)pc * 8 + pidx;
        if (pc < 0 || key < 0 || key >= 4096 || seen[key]) { ASN_STRUCT_FREE(asn_DEF_E2AP_PDU, pdu); continue; }

        void *buf = 0;
        ssize_t n = aper_encode_to_new_buffer(&asn_DEF_E2AP_PDU, 0, pdu, &buf);
        if (n > 0) {
            char path[1024];
            snprintf(path, sizeof path, "%s/synth_pc%ld_%s.per", dir, pc, pres);
            FILE *f = fopen(path, "wb");
            if (f) { fwrite(buf, 1, (size_t)n, f); fclose(f);
                     printf("SYNTH pc=%ld present=%s %zdB -> %s\n", pc, pres, n, path);
                     seen[key] = 1; saved++; }
        }
        free(buf);
        ASN_STRUCT_FREE(asn_DEF_E2AP_PDU, pdu);
    }
    printf("DONE synthesized=%d (tries=%d)\n", saved, tries);
    return saved > 0 ? 0 : 1;
}
