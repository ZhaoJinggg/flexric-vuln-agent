/* gen_baselines — emit valid benign E2AP baselines using FlexRIC's OWN message constructors
 * and encoders (no packet capture / no root needed). Produces one .per per message type so the
 * XER bridge has a seed for every crash candidate class (E2 Setup for duplicate_e2_node;
 * Subscription / Subscription-Delete responses for the unchecked_reference variants that
 * target those messages). Struct fields mirror FlexRIC's own enc/dec round-trip test
 * (test/encode_decode/e2ap/v2_03/test_e2ap_enc_dec_asn.c).
 *
 * usage: gen_baselines <out_dir>
 *   writes <out_dir>/baseline_pc1_setup.per, baseline_pc8_subresp.per,
 *          baseline_pc9_subdelresp.per  (procedure codes verified by re-decoding)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Concrete v2_03 encoders + message structs (compile with -DE2AP_V2). */
#include "v2_03/enc/e2ap_msg_enc_asn.h"
#include "byte_array.h"

static void write_per(const char *dir, const char *name, byte_array_t ba) {
    char path[1024];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    if (!f) { perror("fopen"); return; }
    fwrite(ba.buf, 1, ba.len, f);
    fclose(f);
    printf("WROTE %s (%zuB)\n", path, ba.len);
}

int main(int argc, char **argv) {
    const char *dir = argc > 1 ? argv[1] : "/tmp/baselines";

    /* ---- E2 SETUP REQUEST (procedureCode 1) ---- */
    {
        e2ap_plmn_t plmn = {.mcc = 505, .mnc = 1, .mnc_digit_len = 2};
        global_e2_node_id_t id = {.type = ngran_gNB, .plmn = plmn};
        id.nb_id.nb_id = 0x1234; id.nb_id.unused = 0;

        const size_t len_rf = 1;
        ran_function_t *rf = calloc(len_rf, sizeof(ran_function_t));
        rf[0].id = 32; rf[0].rev = 0;
        const char def[] = "This is the possible definition";
        rf[0].defn = cp_str_to_ba(def);
        const char oid[] = "1.3.6.1.4.1.53148.1.3.2.2";
        rf[0].oid = cp_str_to_ba(oid);

        const size_t len_cca = 1;
        e2ap_node_component_config_add_t *cca = calloc(1, sizeof(*cca));
        cca[0].e2_node_comp_interface_type = F1_E2AP_NODE_COMP_INTERFACE_TYPE;
        cca[0].e2_node_comp_id.type = F1_E2AP_NODE_COMP_INTERFACE_TYPE;
        cca[0].e2_node_comp_id.f1_gnb_du_id = 17;
        const char str_req[] = "NG SETUP REQUEST, 3GPP 38.413 [19] clause 9.2.6.1 ";
        const char str_res[] = "NG SETUP RESPONSE, 3GPP 38.413 [19] clause 9.2.6.2";
        cca[0].e2_node_comp_conf.request = cp_str_to_ba(str_req);
        cca[0].e2_node_comp_conf.response = cp_str_to_ba(str_res);

        e2_setup_request_t sr = {.trans_id = 1, .id = id, .ran_func_item = rf,
                                 .len_rf = len_rf, .comp_conf_add = cca, .len_cca = len_cca};
        byte_array_t ba = e2ap_enc_setup_request_asn(&sr);
        write_per(dir, "baseline_pc1_setup.per", ba);
        free_byte_array(ba);
    }

    /* ---- RIC SUBSCRIPTION RESPONSE (procedureCode 8) ---- */
    {
        const ric_gen_id_t ric_id = {.ric_req_id = 0, .ric_inst_id = 2, .ran_func_id = 12};
        const size_t len_admitted = 1;
        ric_action_admitted_t *admitted = calloc(len_admitted, sizeof(ric_action_admitted_t));
        admitted[0].ric_act_id = 42;
        ric_subscription_response_t sr = {.ric_id = ric_id, .admitted = admitted,
                                          .len_admitted = len_admitted,
                                          .not_admitted = NULL, .len_na = 0};
        byte_array_t ba = e2ap_enc_subscription_response_asn(&sr);
        write_per(dir, "baseline_pc8_subresp.per", ba);
        free_byte_array(ba);
    }

    /* ---- RIC SUBSCRIPTION DELETE RESPONSE (procedureCode 9) ---- */
    {
        const ric_gen_id_t ric_id = {.ric_req_id = 0, .ric_inst_id = 2, .ran_func_id = 12};
        ric_subscription_delete_response_t dr = {.ric_id = ric_id};
        byte_array_t ba = e2ap_enc_subscription_delete_response_asn(&dr);
        write_per(dir, "baseline_pc9_subdelresp.per", ba);
        free_byte_array(ba);
    }

    /* ---- E42 RIC SUBSCRIPTION REQUEST (xApp -> iApp; for 37226: non-existent E2 node) ---- */
    {
        e2ap_plmn_t plmn = {.mcc = 505, .mnc = 1, .mnc_digit_len = 2};
        global_e2_node_id_t id = {.type = ngran_gNB, .plmn = plmn};
        id.nb_id.nb_id = 0x1234; id.nb_id.unused = 0;

        const ric_gen_id_t ric_id = {.ric_req_id = 0, .ric_inst_id = 2, .ran_func_id = 12};
        byte_array_t ev; memset(&ev, 0, sizeof ev);
        const char *etrig = "This is the event trigger";
        ev.buf = malloc(strlen(etrig)); memcpy(ev.buf, etrig, strlen(etrig)); ev.len = strlen(etrig);
        const size_t len_action = 1;
        ric_action_t *action = calloc(len_action, sizeof(ric_action_t));
        action->id = 0; action->type = RIC_ACT_REPORT;
        ric_subscription_request_t sr = {.ric_id = ric_id, .event_trigger = ev,
                                         .action = action, .len_action = len_action};
        e42_ric_subscription_request_t e42 = {.xapp_id = 13, .id = id, .sr = sr};
        byte_array_t ba = e2ap_enc_e42_subscription_request_asn(&e42);
        write_per(dir, "baseline_e42subreq.per", ba);
        free_byte_array(ba);
    }

    printf("DONE\n");
    return 0;
}
