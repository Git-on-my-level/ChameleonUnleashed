#include "iso15693/session.h"
#include "picopass/picopass.h"
#include "st25tb/model.h"
#define ST25TB_RECORD_SIZE 80u
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "slot_api.h"
#include "slot_image.h"
#include "app_status.h"
#include "data_cmd.h"
#include "fds_util.h"
#include "tag_emulation.h"
#include "tag_persistence.h"
#include "fds_ids.h"
#include "nfc_mf1.h"
#include "nfc_14a_4.h"
#include "nfc_seos.h"
#include "lf_tag_em.h"
#include "nfc_mf0_ntag.h"
#include "rfid_main.h"

#define ASSERT(condition) assert(condition)
#define NRF_LOG_INFO(...) ((void)0)
#define NRF_LOG_ERROR(...) ((void)0)
#define NRF_LOG_HEXDUMP_INFO(...)
static tag_specific_type_t tag_specific_type_old2new_hf_values[][2] = {TAG_SPECIFIC_TYPE_OLD2NEW_HF_VALUES};
static tag_specific_type_t tag_specific_type_old2new_lf_values[][2] = {TAG_SPECIFIC_TYPE_OLD2NEW_LF_VALUES};
static tag_slot_config_t slotConfig;
static bool config_trusted = true, m_is_field_on;
/* DEFAULTS */
static uint16_t hf_crc, lf_crc;
static uint32_t hf_words[1125], lf_words[5];
static tag_data_buffer_t hf_buffer = {sizeof(hf_words),(uint8_t *)hf_words,&hf_crc};
static tag_data_buffer_t lf_buffer = {sizeof(lf_words),(uint8_t *)lf_words,&lf_crc};
typedef struct { uint16_t size; uint8_t data[4600]; } test_record_t;
static test_record_t records[35], duplicates[35];
static unsigned retain_at, duplicate_at, corrupt_offset;
static unsigned deletes, fail_delete_at, close_fault_at_write, second_lookup_error;
static bool reverse_records;
static const test_record_t *appears_before_create;
static const test_record_t *replaces_created_journal;
static unsigned conflict_file, conflict_on_config;
static unsigned writes, fail_at, corrupt_at, loads;
static bool track_boot;
static unsigned boot_writes, verified_baselines, boot_order[8];
static bool senses[3], shadow_hf;
static unsigned paused_side;
/* BOOT_STATE */
/* LOAD_STATE */
static void check_paused_side(void) {
    if (paused_side) {
        assert(!senses[paused_side]);
        assert(senses[paused_side == TAG_SENSE_HF ? TAG_SENSE_LF : TAG_SENSE_HF]);
    }
}
static unsigned fail_sides, attempted_sides, delete_error;
static bool residual_dump, fail_after_delete;
static unsigned hf_sense_changes;
static bool slot_sense_held, slot_sense_requested[3];
static bool web_link_active;
static unsigned critical_depth;
static bool inject_field, pending_hf, pending_lf, comparator_ready;
bool lf_tag_125khz_is_emulating(void) { assert(critical_depth); return pending_lf; }
static bool nrfx_nfct_field_check(void) { assert(critical_depth); return pending_hf; }
void lf_tag_init_comparator(void) {
    assert(critical_depth && slot_sense_held && !senses[1] && !senses[2]);
    comparator_ready = true;
}
static struct { unsigned INTENCLR, TASKS_SENSE; } nfct, lpcomp;
#define NRF_NFCT (&nfct)
#define NRF_LPCOMP (&lpcomp)
#define NRF_NFCT_DISABLE_ALL_INT 255
#define LPCOMP_INTENCLR_CROSS_Msk 1
#define LPCOMP_INTENCLR_UP_Msk 2
#define LPCOMP_INTENCLR_DOWN_Msk 4
#define LPCOMP_INTENCLR_READY_Msk 8
static unsigned hash_failure, read_failure, fail_second_write;
static unsigned rf_probes, rf_mutations;
static bool probe_rf;
static void rf_arrival(void) {
    rf_probes++;
    if (senses[TAG_SENSE_HF]) { hf_buffer.buffer[0] ^= 1; rf_mutations++; }
}
#define CRITICAL_REGION_ENTER() do { if (inject_field) g_is_tag_emulating = true; critical_depth++; } while (0)
#define CRITICAL_REGION_EXIT() do { assert(critical_depth); critical_depth--; } while (0)
#define APP_ERROR_CHECK(error) assert((error)==0)
#define NRF_ERROR_INVALID_PARAM 1
#define TAG_FIELD_LED_OFF() ((void)0)
static bool web_link_end(bool resume) { (void)resume; return false; }
bool g_is_tag_emulating;
static int mode = DEVICE_MODE_TAG;
static unsigned index_of(uint16_t id, uint16_t key) {
    if (id == FDS_EMULATION_CONFIG_FILE_ID) return key == FDS_EMULATION_INIT_RECORD_KEY ? 34 : 0;
    if (id == FDS_FACTORY_UNDO_FILE_ID) {assert(key == FDS_FACTORY_UNDO_RECORD_KEY); return 33;}
    unsigned index = id >= FDS_SLOT_TAG_NICK_NAME_FILE_ID_BASE ? 17 + (id-FDS_SLOT_TAG_NICK_NAME_FILE_ID_BASE)*2 : 1 + (id-FDS_SLOT_TAG_DUMP_FILE_ID_BASE)*2;
    assert(key == 1 || key == 2); index += key-1; assert(index < 33); return index;
}
/* PRODUCTION_HASH */
uint32_t fds_hash_sync(uint16_t id,uint16_t key,uint32_t hash) {
    unsigned index=index_of(id,key);
    if (hash_failure == id) return 0;
    return fds_hash_bytes(hash, records[index].data, records[index].size);
}
bool is_slot_enabled(uint8_t slot,tag_sense_type_t sense) {
    return sense==TAG_SENSE_HF?slotConfig.slots[slot].enabled_hf:slotConfig.slots[slot].enabled_lf;
}
static bool fds_write_wait(uint16_t id,uint16_t key,uint16_t length,void *buffer,bool create_only,uint32_t *created_id) {
    if (created_id) *created_id = 0;
    unsigned index=index_of(id,key);
    if (create_only && appears_before_create && (!conflict_file || conflict_file == id)) {
        records[index] = *appears_before_create;
        appears_before_create = NULL;
    }
    if ((records[index].size && duplicates[index].size) ||
            (create_only && (records[index].size || duplicates[index].size))) return false;
    if (probe_rf) rf_arrival();
    if (track_boot) {
        assert(boot_writes < 8);
        boot_order[boot_writes++] = index;
        if (id != FDS_EMULATION_CONFIG_FILE_ID) assert(verified_baselines == 3);
    }
    writes++; if (writes == fail_at || writes == fail_second_write) return false;
    if (id == FDS_SLOT_TAG_DUMP_FILE_ID_BASE) {
        attempted_sides |= key;
        if (fail_sides & key) return false;
    }
    unsigned size=(length+3)&~3u;
    if (writes == retain_at) return true;
    if (writes == duplicate_at) duplicates[index] = records[index];
    assert(size <= sizeof(records[index].data)); records[index].size=size;
    if (created_id) *created_id = 2*index+1;
    memcpy(records[index].data,buffer,size);
    if (id == FDS_FACTORY_UNDO_FILE_ID && replaces_created_journal) {
        duplicates[index] = *replaces_created_journal;
        records[index].size = 0;
        replaces_created_journal = NULL;
    }
    if (!index && conflict_on_config) {
        duplicates[conflict_on_config] = (test_record_t){.size=8,.data={0xac}};
        conflict_on_config = 0;
    }
    if (corrupt_at == writes) { assert(corrupt_offset < size); records[index].data[corrupt_offset] ^= 1; }
    return true;
}
// SDK-level model: enumeration can return two valid generations for a key.
// The production lookup, readback and journal cleanup run against this model.
#define FDS_ERR_INTERNAL 9
typedef unsigned ret_code_t;
typedef struct { unsigned cursor; } fds_find_token_t;
typedef struct { unsigned record_id, file; test_record_t *record; } fds_record_desc_t;
typedef struct { unsigned length_words; } test_header_t;
typedef struct { test_header_t *p_header; uint8_t *p_data; } fds_flash_record_t;
static ret_code_t fds_record_find(uint16_t id, uint16_t key, fds_record_desc_t *desc, fds_find_token_t *token) {
    unsigned i = index_of(id,key);
    if (id == read_failure && !records[i].size) return FDS_ERR_INTERNAL;
    while (token->cursor < 2) {
        if (token->cursor && id == second_lookup_error) return FDS_ERR_INTERNAL;
        unsigned n = token->cursor++ ^ reverse_records;
        test_record_t *record = n ? &duplicates[i] : &records[i];
        if (!record->size) continue;
        *desc = (fds_record_desc_t){2*i+n+1,id,record};
        return NRF_SUCCESS;
    }
    return FDS_ERR_NOT_FOUND;
}
static ret_code_t fds_record_open(fds_record_desc_t *desc, fds_flash_record_t *record) {
    check_paused_side();
    static test_header_t header;
    header.length_words = desc->record->size / 4;
    *record = (fds_flash_record_t){&header,desc->record->data};
    return NRF_SUCCESS;
}
static ret_code_t fds_record_close(fds_record_desc_t *desc) {
    if (close_fault_at_write && close_fault_at_write == writes) return FDS_ERR_INTERNAL;
    if (track_boot && desc->file == FDS_EMULATION_CONFIG_FILE_ID && desc->file != read_failure) {
        assert(desc->record->size == sizeof(factory_config));
        assert(!memcmp(desc->record->data,&factory_config,sizeof(factory_config)));
        verified_baselines |= desc->record == &records[0] ? 1 : 2;
    }
    return desc->file == read_failure ? FDS_ERR_INTERNAL : NRF_SUCCESS;
}
static bool delete_one_sync(fds_record_desc_t *desc) {
    if (++deletes == fail_delete_at || desc->file == delete_error) return false;
    if (!residual_dump || desc->file >= FDS_SLOT_TAG_NICK_NAME_FILE_ID_BASE) desc->record->size = 0;
    if (fail_after_delete) {
        fail_after_delete = false;
        return false;
    }
    return true;
}
/* RECORD_IO */
void get_fds_map_by_slot_sense_type_for_dump(uint8_t slot,tag_sense_type_t sense,fds_slot_record_map_t *map) {
    *map=(fds_slot_record_map_t){sense,FDS_SLOT_TAG_DUMP_FILE_ID_BASE+slot};
}
void get_fds_map_by_slot_sense_type_for_nick(uint8_t slot,tag_sense_type_t sense,fds_slot_record_map_t *map) {
    *map=(fds_slot_record_map_t){sense,FDS_SLOT_TAG_NICK_NAME_FILE_ID_BASE+slot};
}
int get_device_mode(void) {return mode;}
void tag_mode_enter(void) {mode=DEVICE_MODE_TAG;}
static bool rf_write_on_resume;
static unsigned crypto_prepares;

void mf1_emulator_crypto_prepare(void) { crypto_prepares++; }

void nfc_tag_14a_sense_switch(bool enabled) {
    tag_specific_type_t type = slotConfig.slots[slotConfig.active_slot].tag_hf;
    if (enabled && type >= TAG_TYPE_MIFARE_Mini && type <= TAG_TYPE_MIFARE_4096) {
        assert(crypto_prepares);
        crypto_prepares--;
    }
    hf_sense_changes++;
    senses[TAG_SENSE_HF]=enabled;
    if (enabled && rf_write_on_resume) {((uint8_t *)hf_words)[300]++;rf_write_on_resume=false;}
}
void lf_tag_125khz_sense_switch(bool enabled) {senses[TAG_SENSE_LF]=enabled;}
uint8_t tag_emulation_get_slot(void) {return slotConfig.active_slot;}
void tag_emulation_set_slot(uint8_t slot) {slotConfig.active_slot=slot;}
void tag_emulation_get_specific_types_by_slot(uint8_t slot,tag_slot_specific_type_t *types) {
    *types=(tag_slot_specific_type_t){slotConfig.slots[slot].tag_hf,slotConfig.slots[slot].tag_lf};
}
void apply_slot_change(uint8_t previous,uint8_t slot) {}
void light_up_by_slot(void) {}
void calc_14a_crc_lut(uint8_t *bytes,size_t size,uint8_t *result) {
    uint16_t sum=0;for(size_t i=0;i<size;i++)sum+=bytes[i];memcpy(result,&sum,2);
}
static tag_specific_type_t m_tag_type;
/* PRODUCTION_GEOMETRY */
tag_sense_type_t get_sense_type_from_tag_type(tag_specific_type_t type) {
    if (type == TAG_TYPE_HF14A_4 || type == TAG_TYPE_SEOS) return TAG_SENSE_HF;
    slot_image_shape_t shape;return slot_image_shape(type,&shape)?shape.sense:TAG_SENSE_NO;
}
tag_data_buffer_t *get_buffer_by_tag_type(tag_specific_type_t type) {
    tag_sense_type_t sense=get_sense_type_from_tag_type(type);
    return sense==TAG_SENSE_HF?&hf_buffer:sense==TAG_SENSE_LF?&lf_buffer:NULL;
}
static nfc_tag_mf1_information_t *classic_image;
static nfc_tag_mf0_ntag_information_t *m_tag_information;
/* SHADOW_CALLBACKS */
/* PRODUCTION_ST25_SAVE */
static int save_size(tag_specific_type_t type,tag_data_buffer_t *buffer) {
    if (type == TAG_TYPE_ST25TB512_AT) return nfc_st25tb_data_savecb(type,buffer);
    slot_image_shape_t shape;
    if (shadow_hf && get_sense_type_from_tag_type(type)==TAG_SENSE_HF) return 0;
    return slot_image_shape(type,&shape)?shape.native_bytes:0;
}
static tag_datas_savecb_t get_data_savecb_from_tag_type(tag_specific_type_t type) {
    if (type == m_tag_type && type == TAG_TYPE_MIFARE_1024) return nfc_tag_mf1_data_savecb;
    if (type == m_tag_type && type == TAG_TYPE_NTAG_213) return nfc_tag_mf0_ntag_data_savecb;
    return save_size;
}
#define m_tag_data_buffer_hf hf_words
#define m_tag_data_buffer_lf lf_words
#define m_tag_data_hf_crc hf_crc
#define m_tag_data_lf_crc lf_crc
static unsigned reject_loads[3];
static int load_size(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    slot_image_shape_t shape;
    if (!slot_image_shape(type,&shape)) return 0;
    check_paused_side();
    if (reject_loads[shape.sense]) {
        reject_loads[shape.sense]--;
        buffer->buffer[0] ^= 0xff;
        return -1;
    }
    if (buffer->length >= shape.native_bytes) loads++;
    return shape.native_bytes;
}
static tag_datas_loadcb_t get_data_loadcb_from_tag_type(tag_specific_type_t type) {return load_size;}
bool tag_emulation_web_link_stop(void) {return false;}
static unsigned factory_calls, fail_factory;
static void seed(uint8_t slot, tag_sense_type_t sense, tag_specific_type_t type, uint8_t value);
static bool factory(uint8_t slot, tag_specific_type_t type) {
    check_paused_side();
    if (++factory_calls == fail_factory) return false;
    switch (type) {
        /* FACTORY_MAP */
        default: return false;
    }
}
static tag_datas_factory_t get_data_factory_from_tag_type(tag_specific_type_t type) { return factory; }
/* PRODUCTION_STORAGE */
// Any reset or retention write on a failed save is fatal to this test.
static bool m_system_off_processing, g_is_low_battery_shutdown, m_is_a_btn_release, m_is_b_btn_release;
static bool entering;
static unsigned requested_at, retries;
#define SLEEP_DELAY_MS_BUTTON_CLICK 10
#define APP_TIMER_TICKS(ms) (ms)
#define WEB_UPDATE_RESTART_DELAY_MS 100
#define PACKED __attribute__((packed))
#define sd_power_gpregret_clr(...) (assert(false), 1)
#define sd_power_gpregret_set(...) (assert(false), 1)
#define sd_nvic_SystemReset() (assert(false), 1)
#define nrf_pwr_mgmt_shutdown(...) assert(false)
#define __NOP() assert(false)
static unsigned app_timer_cnt_get(void) { return 200; }
static unsigned app_timer_cnt_diff_compute(unsigned now, unsigned then) { return now - then; }
static bool pause_emulation(void) { tag_emulation_sense_hold(true); return true; }
static void sleep_timer_start(unsigned delay) { assert(delay == SLEEP_DELAY_MS_BUTTON_CLICK); retries++; }
#include "dataframe.h"
bool usb_cdc_tx_ready(void) { return true; }
#define data_frame_make mock_reply
#define data_frame_tx_t mock_reply_t
typedef struct { unsigned status, size; } data_frame_tx_t;
static data_frame_tx_t *data_frame_make(unsigned cmd, unsigned status, unsigned size, void *data) {
    static data_frame_tx_t reply;
    reply.size = size;
    reply.status = status;
    return &reply;
}
bool is_tag_specific_type_valid(tag_specific_type_t type) {
    return get_sense_type_from_tag_type(type) != TAG_SENSE_NO;
}
static nfc_tag_14a_coll_res_entity_t type4_identity;
static unsigned identity_writes;
bool is_valid_uid_size(uint8_t size) { return size == 4 || size == 7 || size == 10; }
static nfc_tag_14a_coll_res_reference_t *get_coll_res_data(bool write) {
    static nfc_tag_14a_coll_res_reference_t ref = {
        &type4_identity.size, type4_identity.atqa, type4_identity.sak, type4_identity.uid, &type4_identity.ats
    };
    if (!write && slotConfig.slots[slotConfig.active_slot].tag_hf != TAG_TYPE_HF14A_4) return NULL;
    if (write) identity_writes++;
    return &ref;
}
static void reader_mode_enter(void) {
    mode = DEVICE_MODE_READER;
    tag_emulation_sense_end();
}
/* RESET_AND_DELETE */
#include <stdatomic.h>
static uint32_t session, renewed;
static int previous_mode;
static bool reader_session, end_after_tearoff;
static api_source_t session_source;
static atomic_uchar disconnected_sources;
#define web_tearoff_active() false
#define web_tearoff_cancel() assert(false)
#define classic_job_reset() ((void)0)
#define nfca_session_close() ((void)0)
#define mf1_darkside_reset() ((void)0)
#define web_update_entering() false
#define BLE_API_RESPONSE_MAX 64
#define ble_api_request(...) 0
#define ble_slave_rf_only() false
#define hf_sniff_stop() ((void)0)
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
static unsigned dispatch_status, dispatch_calls;
static void auto_response_data(data_frame_tx_t *reply) { dispatch_status = reply->status; }
typedef data_frame_tx_t *(*handler_t)(uint16_t,uint16_t,uint16_t,uint8_t *);
static data_frame_tx_t *probe_handler(uint16_t cmd,uint16_t status,uint16_t len,uint8_t *data) {
    dispatch_calls++;
    return data_frame_make(cmd,STATUS_SUCCESS,0,NULL);
}
static struct { uint16_t cmd; handler_t cmd_before, cmd_processor, cmd_after; } m_data_cmd_map[] = {
    {0, probe_handler, probe_handler, probe_handler}
};
/* SERIAL_DISPATCH */
static void dispatch_expect(uint16_t cmd, bool allowed) {
    dispatch_status = dispatch_calls = 0;
    m_data_cmd_map[0].cmd = cmd;
    on_data_frame_received(cmd,0,0,NULL);
    unsigned error = tag_emulation_images_ready() ? STATUS_INVALID_SLOT_TYPE : STATUS_FLASH_READ_FAIL;
    assert(dispatch_status == (allowed ? STATUS_SUCCESS : error));
    assert(dispatch_calls == (allowed ? 1 : 0));
}
static uint8_t output[512], encoded[4500];
static uint32_t image_words[1125], decoded_words[1125];
static api_response_t raw_call(const char *op,const uint8_t *data,size_t size) {
    static const struct { const char *name; api_operation_t operation; } routes[] = {
        {"open", API_SLOT_OPEN}, {"read", API_SLOT_READ}, {"begin", API_SLOT_BEGIN},
        {"write", API_SLOT_WRITE}, {"commit", API_SLOT_COMMIT}, {"activate", API_SLOT_ACTIVATE},
        {"nick", API_SLOT_NICK}, {"enable", API_SLOT_ENABLE}, {"clear", API_SLOT_CLEAR}
    };
    api_operation_t operation = API_UNKNOWN_WRITE;
    for (unsigned i = 0; i < sizeof(routes) / sizeof(routes[0]); i++)
        if (!strcmp(op, routes[i].name)) operation = routes[i].operation;
    return web_slots_request(operation,data,size,output,sizeof(output));
}
static void revision_bytes(uint8_t *bytes,uint8_t slot,tag_sense_type_t sense) {
    uint32_t revision=tag_emulation_place_revision(slot,sense);
    for(unsigned i=0;i<4;i++)bytes[i]=revision>>(24-8*i);
}
static api_response_t call(const char *op,const uint8_t *data,size_t size) {
    uint8_t guarded[64];
    if(!strcmp(op,"begin") && size==4) {
        memcpy(guarded,data,4);revision_bytes(guarded+4,data[0],data[1]);
        return raw_call(op,guarded,8);
    }
    if(!strcmp(op,"activate") && size==1) {
        guarded[0]=data[0];revision_bytes(guarded+1,data[0],TAG_SENSE_HF);revision_bytes(guarded+5,data[0],TAG_SENSE_LF);
        return raw_call(op,guarded,9);
    }
    if((!strcmp(op,"nick") || !strcmp(op,"enable") || !strcmp(op,"clear")) && size>=2) {
        assert(size+4<=sizeof(guarded));memcpy(guarded,data,2);revision_bytes(guarded+2,data[0],data[1]);
        memcpy(guarded+6,data+2,size-2);return raw_call(op,guarded,size+4);
    }
    return raw_call(op,data,size);
}
static void seed(uint8_t slot,tag_sense_type_t sense,tag_specific_type_t type,uint8_t value) {
    slot_image_shape_t shape;assert(slot_image_shape(type,&shape));
    memset(image_words,0,sizeof(image_words));
    if(sense==TAG_SENSE_HF) {
        nfc_tag_14a_coll_res_entity_t *id=(void *)image_words;id->size=4;memset(id->uid,value,4);id->sak[0]=8;id->atqa[0]=4;
        if(shape.unit_bytes==16) {
            nfc_tag_mf1_information_t *image=(void *)image_words;image->config.prng_type=1;
            memset(image->memory,value,shape.memory_bytes);
        } else {
            nfc_tag_mf0_ntag_information_t *image=(void *)image_words;memset(image->memory,value,shape.memory_bytes);
        }
    } else memset(image_words,value,shape.native_bytes);
    fds_slot_record_map_t map;get_fds_map_by_slot_sense_type_for_dump(slot,sense,&map);
    assert(fds_write_sync(map.id,map.key,shape.native_bytes,image_words));
    if(sense==TAG_SENSE_HF){slotConfig.slots[slot].tag_hf=type;slotConfig.slots[slot].enabled_hf=true;}
    else {slotConfig.slots[slot].tag_lf=type;slotConfig.slots[slot].enabled_lf=true;}
}
static uint16_t make_upload(void) {
    memset(image_words,0,sizeof(image_words));
    nfc_tag_mf1_information_t *image=(void *)image_words;
    image->res_coll.size=7;memset(image->res_coll.uid,0xab,7);image->res_coll.atqa[0]=4;image->res_coll.sak[0]=0x18;
    image->res_coll.ats.length=3;memcpy(image->res_coll.ats.data,"ATS",3);
    image->config.mode_gen1a_magic=true;image->config.mode_gen2_magic=true;
    image->config.mode_block_write=3;image->config.prng_type=2;
    for(unsigned i=0;i<4096;i++)((uint8_t *)image->memory)[i]=i;
    uint16_t size;assert(slot_image_encode(TAG_TYPE_MIFARE_4096,(uint8_t *)image_words,sizeof(image_words),encoded,sizeof(encoded),&size));
    slot_image_shape_t shape;assert(slot_image_decode(encoded,size,(uint8_t *)decoded_words,sizeof(decoded_words),&shape));
    assert(shape.native_bytes<=sizeof(image_words));assert(!memcmp(image_words,decoded_words,shape.native_bytes));
    return size;
}
static void upload(uint16_t size, uint8_t slot, tag_sense_type_t sense) {
    uint8_t begin[]={slot,sense,size>>8,size};assert(call("begin",begin,4).status==200);
    uint8_t wrong[]={0,1,0};assert(call("write",wrong,3).status==400);
    assert(call("commit",(uint8_t[]){1,1,'x'},3).status==409);
    for(unsigned offset=0;offset<size;offset+=500) {
        uint8_t data[502];unsigned count=size-offset<500?size-offset:500;
        data[0]=offset>>8;data[1]=offset;memcpy(data+2,encoded+offset,count);
        assert(call("write",data,count+2).status==200 && ((output[0]<<8)|output[1])==offset+count);
    }
}
static void roundtrips(void) {
    for(unsigned type=100;type<=1108;type++) {
        slot_image_shape_t shape;if(!slot_image_shape(type,&shape))continue;
        memset(image_words,0,sizeof(image_words));
        if(shape.sense==TAG_SENSE_HF) {
            nfc_tag_14a_coll_res_entity_t *id=(void *)image_words;id->size=10;memset(id->uid,42,10);
        }
        uint16_t size;assert(slot_image_encode(type,(uint8_t *)image_words,sizeof(image_words),encoded,sizeof(encoded),&size));
        assert(slot_image_decode(encoded,size,(uint8_t *)decoded_words,sizeof(decoded_words),&shape));
        assert(!memcmp(image_words,decoded_words,shape.native_bytes));
        assert(!slot_image_decode(encoded,size-1,(uint8_t *)decoded_words,sizeof(decoded_words),&shape));
    }
}
static void type2_flag_restore_test(void) {
    // Same Type 1105 envelope as the Rust serial protocol test.
    uint8_t wire[153] = {1,4,81,4,0,132,4,0,5,1,2,3,4,0x44,0,0,1,2,0,0,20};
    wire[21 + 83] = 0x80;
    wire[21 + 87] = 0x01;
    wire[21 + 91] = 0x83;
    uint8_t plan[] = {0,7,TAG_SENSE_HF,0,0,4,81};
    uint8_t begin[] = {1,7,TAG_SENSE_HF,0,sizeof(wire),0,0,0,0};
    uint8_t chunk[7 + sizeof(wire)] = {2};
    uint8_t commit[] = {3,0,0,0,0,1,0};
    uint16_t length;
    assert(slot_restore_request(plan,sizeof(plan),output,&length) == STATUS_SUCCESS);
    memcpy(begin+5,output,4);
    assert(slot_restore_request(begin,sizeof(begin),output,&length) == STATUS_SUCCESS);
    memcpy(chunk+1,output,4);
    memcpy(commit+1,output,4);
    memcpy(chunk+7,wire,sizeof(wire));
    assert(slot_restore_request(chunk,sizeof(chunk),output,&length) == STATUS_SUCCESS);
    assert(slot_restore_request(commit,sizeof(commit),output,&length) == STATUS_SUCCESS);
    uint8_t read[] = {0,0,0,0,0,0,0,sizeof(wire)};
    assert(slot_snapshot_request((uint8_t[]){7,TAG_SENSE_HF},2,output,sizeof(output),&length) == STATUS_SUCCESS);
    memcpy(read,output,4);
    assert(slot_snapshot_request(read,sizeof(read),output,sizeof(output),&length) == STATUS_SUCCESS);
    assert(length == sizeof(wire) && !memcmp(wire,output,length));
    assert(slot_snapshot_request(read,4,output,sizeof(output),&length) == STATUS_SUCCESS);
}

static void serial_restore_tests(void) {
    mode = DEVICE_MODE_READER;
    slotConfig.active_slot = 0;
    uint8_t plan[] = {0, 6, TAG_SENSE_LF, 0, 0, 0, 100};
    uint8_t begin[] = {1, 6, TAG_SENSE_LF, 0, 14, 0, 0, 0, 0};
    uint8_t chunk[] = {2, 0,0,0,0, 0,0, 1,0,100,5,0,5,0,0,0,1,2,3,4,5};
    uint8_t commit[] = {3, 0,0,0,0, 0,0};
    uint16_t length;
    unsigned index = index_of(0x1106, TAG_SENSE_LF);
    for (unsigned attempt = 0; attempt < 11; attempt++) {
        unsigned before = writes;
        assert(slot_restore_request(plan,sizeof(plan),output,&length)==STATUS_SUCCESS && length==4);
        memcpy(begin+5,output,4);
        assert(slot_restore_request(begin,sizeof(begin),output,&length)==STATUS_SUCCESS && length==4);
        memcpy(chunk+1,output,4);
        memcpy(commit+1,output,4);
        assert(slot_restore_request(chunk,sizeof(chunk),output,&length)==STATUS_SUCCESS);
        if (attempt == 0) {
            // A button selects an occupied slot after the last chunk.
            tag_emulation_set_slot(1);
            assert(slot_restore_request(commit,sizeof(commit),output,&length)==STATUS_BUSY);
            assert(writes == before && !records[index].size);
            tag_emulation_set_slot(0);
        } else if (attempt == 1) {
            slotConfig.slots[6].tag_lf = TAG_TYPE_VIKING;
            assert(slot_restore_request(commit,sizeof(commit),output,&length)==STATUS_BUSY);
            assert(writes == before && !records[index].size);
            slotConfig.slots[6].tag_lf = TAG_TYPE_UNDEFINED;
        } else if (attempt < 10) {
            // Disable, image, nickname, final configuration. Inject both
            // explicit write failures and acknowledged but corrupt writes.
            if (attempt < 6) fail_at = writes + attempt - 1;
            else corrupt_at = writes + attempt - 5;
            assert(slot_restore_request(commit,sizeof(commit),output,&length)==STATUS_FLASH_WRITE_FAIL);
            fail_at = corrupt_at = 0;
            if (records[index].size || records[index_of(0x1206,TAG_SENSE_LF)].size) {
                assert(slot_restore_request(plan,sizeof(plan),output,&length)==STATUS_BUSY);
                // Isolate the next fault after observing the refused retry.
                records[index].size = records[index_of(0x1206,TAG_SENSE_LF)].size = 0;
            }
        } else {
            assert(slot_restore_request(commit,sizeof(commit),output,&length)==STATUS_SUCCESS);
            tag_slot_config_t stored;
            memcpy(&stored,records[0].data,sizeof(stored));
            assert(stored.active_slot==0 && stored.slots[6].tag_lf==100 && !stored.slots[6].enabled_lf);
            assert(records[index].size==8 && !memcmp(records[index].data,chunk+16,5));
            assert(slot_restore_request(plan,sizeof(plan),output,&length)==STATUS_BUSY);
        }
    }

    // A failed source save must leave selection and the dirty live buffer intact.
    seed(5,TAG_SENSE_LF,TAG_TYPE_VIKING,3);
    tag_emulation_set_slot(5);
    tag_emulation_load_data();
    lf_buffer.buffer[0] = 9;
    fail_at = writes + 1;
    assert(!tag_emulation_change_slot(6,false) && tag_emulation_get_slot()==5 && lf_buffer.buffer[0]==9);
    fail_at = 0;
    corrupt_at = writes + 1;
    assert(!tag_emulation_change_slot(6,false) && tag_emulation_get_slot()==5);
    corrupt_at = 0;
    fail_at = writes + 1;
    assert(!tag_emulation_save());
    fail_at = writes + 2;
    assert(!tag_emulation_save()); // data saved but configuration failed
    fail_at = 0;
    assert(tag_emulation_save());

    // A failed factory read cannot publish stale shared bytes as a new side.
    tag_emulation_set_slot(7);
    assert(!tag_emulation_load_clone(7,TAG_TYPE_VIKING));
    assert(!slotConfig.slots[7].tag_lf);
    uint8_t defaults[] = {1,2,3,4};
    assert(fds_write_sync(0x1107,TAG_SENSE_LF,4,defaults));
    assert(tag_emulation_load_clone(7,TAG_TYPE_VIKING));
    assert(slotConfig.slots[7].enabled_lf && !slotConfig.slots[7].enabled_hf);
    lf_buffer.buffer[0] = 8;
    assert(!tag_emulation_verify_clone(TAG_SENSE_LF));
    assert(tag_emulation_save() && tag_emulation_verify_clone(TAG_SENSE_LF));
    assert(!tag_emulation_load_clone(7,TAG_TYPE_VIKING));
}

static void ats_boundaries(void) {
    nfc_tag_14a_coll_res_entity_t *id = (void *)image_words;
    memset(image_words,0,sizeof(image_words));
    id->size = 4;
    id->ats.length = 254;
    uint16_t size;
    slot_image_shape_t shape;
    assert(slot_image_encode(TAG_TYPE_MIFARE_Mini,(uint8_t *)image_words,sizeof(image_words),encoded,sizeof(encoded),&size));
    assert(slot_image_decode(encoded,size,(uint8_t *)decoded_words,sizeof(decoded_words),&shape));
    id->ats.length = 255;
    assert(!slot_image_encode(TAG_TYPE_MIFARE_Mini,(uint8_t *)image_words,sizeof(image_words),encoded,sizeof(encoded),&size));
    encoded[7] = 255;
    assert(!slot_image_decode(encoded,size+1,(uint8_t *)decoded_words,sizeof(decoded_words),&shape));
}

static void seed_pair(uint8_t slot, uint8_t value) {
    seed(slot, TAG_SENSE_HF, TAG_TYPE_NTAG_213, value);
    seed(slot, TAG_SENSE_LF, TAG_TYPE_EM410X, value);
}

static void failed_selection_tests(void) {
    mode = DEVICE_MODE_TAG;
    tag_emulation_set_slot(0);
    seed_pair(0, 0x41);
    assert(tag_emulation_load_data());
    tag_emulation_sense_run();
    uint8_t source_hf[sizeof(hf_words)], source_lf[sizeof(lf_words)];
    memcpy(source_hf, hf_words, sizeof(source_hf));
    memcpy(source_lf, lf_words, sizeof(source_lf));
    uint16_t crc_h = hf_crc, crc_l = lf_crc;
    for (unsigned sense = TAG_SENSE_LF; sense <= TAG_SENSE_HF; sense++) {
        uint8_t dest[] = {1, sense}, src[] = {0, sense};
        for (unsigned fault = 0; fault < 3; fault++) {
            seed_pair(1, 0x82);
            unsigned i = index_of(FDS_SLOT_TAG_DUMP_FILE_ID_BASE + 1, sense);
            if (fault == 0) records[i].size = 0;
            else if (fault == 1) records[i].size = 4;
            else if (sense == TAG_SENSE_HF)
                records[i].data[offsetof(nfc_tag_14a_coll_res_entity_t, size)] = 6;
            else records[i].size += 4;
            unsigned before = writes;
            assert(!tag_emulation_change_slot(1, true));
            assert(!tag_emulation_change_slot(1, false));
            assert(tag_emulation_get_slot() == 0 && writes == before && senses[1] && senses[2]);
            assert(!memcmp(source_hf, hf_words, sizeof(source_hf)) && hf_crc == crc_h);
            assert(!memcmp(source_lf, lf_words, sizeof(source_lf)) && lf_crc == crc_l);
            uint16_t length;
            assert(slot_snapshot_request(dest, 2, output, sizeof(output), &length) == STATUS_INVALID_SLOT_TYPE);
            assert(!length);
            assert(slot_snapshot_request(src, 2, output, sizeof(output), &length) == STATUS_SUCCESS);
            assert(length == 6);
            // A boot or explicit reload failure invalidates just that side.
            tag_emulation_set_slot(1);
            assert(!tag_emulation_load_data());
            assert(slot_snapshot_request(dest, 2, output, sizeof(output), &length) == STATUS_INVALID_SLOT_TYPE);
            uint8_t other[] = {1, sense == TAG_SENSE_LF ? TAG_SENSE_HF : TAG_SENSE_LF};
            assert(slot_snapshot_request(other, 2, output, sizeof(output), &length) == STATUS_SUCCESS);
            assert(!tag_emulation_save() && writes == before);
            tag_emulation_set_slot(0);
            assert(tag_emulation_load_data());
        }
        // A loader may touch shared RAM and then fail even on a well-sized record.
        seed_pair(1, 0x82);
        uint16_t length;
        reject_loads[sense] = 1;
        assert(!tag_emulation_change_slot(1, true) && tag_emulation_get_slot() == 0);
        assert(!memcmp(source_hf, hf_words, sizeof(source_hf)) && !memcmp(source_lf, lf_words, sizeof(source_lf)));
        assert(slot_snapshot_request(src, 2, output, sizeof(output), &length) == STATUS_SUCCESS);
        uint8_t read[8] = {0,0,0,0, 0,9, 0,1};
        memcpy(read, output, 4);
        // Selection uses native scratch only. The existing 1043 token stays frozen.
        assert(tag_emulation_change_slot(1, true));
        assert(slot_snapshot_request(read, 8, output, sizeof(output), &length) == STATUS_SUCCESS);
        assert(length == 1 && output[0] == 0x41);
        assert(tag_emulation_change_slot(0, true));
        // If the original loader also rejects rollback, quarantine only that side.
        reject_loads[sense] = 2;
        assert(!tag_emulation_change_slot(1, true) && tag_emulation_get_slot() == 0);
        assert(!senses[sense] && !reject_loads[sense]);
        assert(slot_snapshot_request(src, 2, output, sizeof(output), &length) == STATUS_INVALID_SLOT_TYPE);
        dispatch_expect(DATA_CMD_HF14A_SCAN,false);
        assert(tag_emulation_save());
        dispatch_expect(DATA_CMD_HF14A_SCAN,true);
        assert(senses[sense] && slot_snapshot_request(src, 2, output, sizeof(output), &length) == STATUS_SUCCESS);
    }
    seed_pair(1, 0x82);
    assert(tag_emulation_change_slot(1, true));
    assert(lf_buffer.buffer[0] == 0x82 && ((nfc_tag_14a_coll_res_entity_t *)hf_words)->uid[0] == 0x82);
    assert(tag_emulation_change_slot(0, true));
}

static void failed_delete_tests(void) {
    for (unsigned sense = TAG_SENSE_LF; sense <= TAG_SENSE_HF; sense++) {
        seed_pair(0, 0x41);
        assert(tag_emulation_load_data());
        uint8_t cmd[] = {0, sense};
        for (unsigned fault = 0; fault < 2; fault++) {
            delete_error = fault ? 0 : FDS_SLOT_TAG_DUMP_FILE_ID_BASE;
            residual_dump = fault;
            assert(cmd_processor_delete_slot_sense_type(0,0,2,cmd)->status == STATUS_FLASH_WRITE_FAIL);
            assert(call("clear",cmd,2).status == 200 && output[1] == STATUS_FLASH_WRITE_FAIL);
            assert(slotConfig.slots[0].tag_hf && slotConfig.slots[0].tag_lf && is_slot_enabled(0,sense));
            assert(fds_is_exists(FDS_SLOT_TAG_DUMP_FILE_ID_BASE,sense));
            // 1044 cannot plan an empty-side write over the failed deletion.
            uint8_t plan[] = {0,0,sense,0,0,0,100};
            uint16_t length;
            assert(slot_restore_request(plan,sizeof(plan),output,&length) == STATUS_BUSY);
        }
        residual_dump = false;
        assert(cmd_processor_delete_slot_sense_type(0,0,2,cmd)->status == STATUS_SUCCESS);
        assert(!fds_is_exists(FDS_SLOT_TAG_DUMP_FILE_ID_BASE,sense) && !is_slot_enabled(0,sense));
        assert(sense == TAG_SENSE_LF ? slotConfig.slots[0].tag_hf : slotConfig.slots[0].tag_lf);
    }
}

static void reset_failure_tests(void) {
    for (unsigned path = 0; path < 5; path++) {
        for (unsigned mask = 1; mask <= (TAG_SENSE_HF | TAG_SENSE_LF); mask++) {
            seed_pair(0, 0x41);
            assert(tag_emulation_load_data());
            tag_emulation_sense_run();
            hf_buffer.buffer[0] ^= 1;
            lf_buffer.buffer[0] ^= 1;
            fail_sides = mask;
            retries = attempted_sides = 0;
            switch (path) {
            case 0:
                m_system_off_processing = true;
                assert(!prepare_system_off() && !m_system_off_processing && retries == 1);
                break;
            case 1:
                m_is_a_btn_release = true;
                restart_full_boot();
                assert(!m_is_a_btn_release && retries == 1 && senses[1] && senses[2]);
                break;
            case 2:
                entering = true;
                web_update_poll();
                assert(!entering && !slot_sense_held && senses[1] && senses[2]);
                break;
            case 3:
                assert(cmd_processor_enter_bootloader(0,0,0,NULL)->status == STATUS_FLASH_WRITE_FAIL);
                assert(!slot_sense_held && senses[1] && senses[2]);
                break;
            case 4:
                g_is_low_battery_shutdown = true;
                assert(prepare_system_off() && !retries);
                g_is_low_battery_shutdown = false;
                break;
            }
            assert(attempted_sides == (TAG_SENSE_HF | TAG_SENSE_LF));
            for (unsigned sense = TAG_SENSE_LF; sense <= TAG_SENSE_HF; sense++) {
                unsigned i = index_of(FDS_SLOT_TAG_DUMP_FILE_ID_BASE, sense);
                uint8_t *live = sense == TAG_SENSE_HF ? hf_buffer.buffer : lf_buffer.buffer;
                assert((records[i].data[0] != live[0]) == !!(mask & sense));
            }
            fail_sides = attempted_sides = 0;
            assert(tag_emulation_save() && attempted_sides == mask);
        }
    }
}

static void shadow_retry_tests(void) {
    for (unsigned classic = 0; classic < 2; classic++) {
        memset(hf_words, 0, sizeof(hf_words));
        m_tag_type = classic ? TAG_TYPE_MIFARE_1024 : TAG_TYPE_NTAG_213;
        classic_image = (void *)hf_words;
        m_tag_information = (void *)hf_words;
        if (classic) classic_image->config.mode_block_write = NFC_TAG_MF1_WRITE_SHADOW_REQ;
        else m_tag_information->config.mode_block_write = NFC_TAG_MF0_NTAG_WRITE_SHADOW_REQ;
        slotConfig.active_slot = 0;
        slotConfig.slots[0].tag_hf = m_tag_type;
        slotConfig.slots[0].tag_lf = TAG_TYPE_UNDEFINED;
        tag_datas_savecb_t save = get_data_savecb_from_tag_type(m_tag_type);
        int size = save(m_tag_type, &hf_buffer);
        assert(size > 0);
        // The final bytes even match the cached CRC. Persistence must still run.
        assert(transition_shadow_request(save, &hf_buffer, false));
        calc_14a_crc_lut(hf_buffer.buffer, size, (uint8_t *)&hf_crc);
        assert(transition_shadow_request(save, &hf_buffer, true));
        unsigned before = writes;
        fail_at = before + 1;
        corrupt_at = before + 2;
        for (unsigned attempt = 1; attempt <= 2; attempt++) {
            assert(!tag_emulation_change_slot(1, false));
            assert(writes == before + attempt && tag_emulation_get_slot() == 0);
            if (classic) assert(classic_image->config.mode_block_write == NFC_TAG_MF1_WRITE_SHADOW_REQ);
            else assert(m_tag_information->config.mode_block_write == NFC_TAG_MF0_NTAG_WRITE_SHADOW_REQ);
        }
        fail_at = corrupt_at = 0;
        assert(tag_emulation_save_data() && writes == before + 3);
        if (classic) assert(classic_image->config.mode_block_write == NFC_TAG_MF1_WRITE_SHADOW);
        else assert(m_tag_information->config.mode_block_write == NFC_TAG_MF0_NTAG_WRITE_SHADOW);
        assert(fds_record_matches(FDS_SLOT_TAG_DUMP_FILE_ID_BASE, TAG_SENSE_HF, size, hf_buffer.buffer));
        assert(save(m_tag_type, &hf_buffer) == 0);
        assert(tag_emulation_save_data() && writes == before + 3);
    }
}

static void configuration_tests(void) {
    m_tag_type = TAG_TYPE_UNDEFINED;
    memset(records, 0, sizeof(records));
    memset(&slotConfig, 0, sizeof(slotConfig));
    factory_calls = 0;
    read_failure = 0x1102;
    assert(!tag_emulation_load_config() && !factory_calls && !tag_emulation_save());
    read_failure = 0;
    fail_factory = 3;
    assert(!tag_emulation_load_config() && !tag_emulation_save() && records[0].size && records[34].size);
    fail_factory = 0;
    assert(tag_emulation_load_config() && tag_emulation_config_trusted());
    assert(!memcmp(&factory_config, &slotConfig, sizeof(slotConfig)));
    assert(factory_calls == 7 && tag_emulation_load_data() && !records[34].size);
    assert(fds_record_matches(0x1000,1,sizeof(factory_config),(const uint8_t *)&factory_config));
    unsigned before = writes;
    for (unsigned fault = 0; fault < 4; fault++) {
        records[0].size = sizeof(factory_config);
        memcpy(records[0].data, &factory_config, sizeof(factory_config));
        if (fault == 0) read_failure = FDS_EMULATION_CONFIG_FILE_ID;
        if (fault == 1) records[0].size -= 4;
        if (fault == 2) records[0].data[1] = TAG_MAX_SLOT_NUM;
        if (fault == 3) records[0].data[0] = 255;
        assert(!tag_emulation_load_config() && !tag_emulation_config_trusted());
        dispatch_expect(DATA_CMD_MF1_GET_EMULATOR_CONFIG,false);
        dispatch_expect(DATA_CMD_MF0_NTAG_GET_EMULATOR_CONFIG,false);
        dispatch_expect(DATA_CMD_HF14A_GET_ANTI_COLL_DATA,false);
        dispatch_expect(DATA_CMD_HF14A_SCAN,false);
        dispatch_expect(DATA_CMD_EM410X_SCAN,false);
        dispatch_expect(DATA_CMD_EM410X_GET_EMU_ID,false);
        dispatch_expect(DATA_CMD_CHANGE_DEVICE_MODE,false);
        assert(image_command_status(DATA_CMD_CHANGE_DEVICE_MODE,1,(uint8_t[]){1}) == STATUS_FLASH_READ_FAIL);
        dispatch_expect(DATA_CMD_GET_APP_VERSION,true);
        read_failure = 0;
        assert(!tag_emulation_save() && !tag_emulation_change_slot(2,false));
        assert(!tag_emulation_factory_data(4,TAG_TYPE_EM410X));
        uint16_t length;
        uint8_t plan[] = {0,4,TAG_SENSE_LF,0,0,0,100};
        assert(slot_restore_request(plan,sizeof(plan),output,&length) == STATUS_FLASH_READ_FAIL);
        assert(slot_snapshot_request((uint8_t[]){0,TAG_SENSE_HF},2,output,sizeof(output),&length) == STATUS_FLASH_READ_FAIL);
        assert(!tag_emulation_place_revision(0,TAG_SENSE_HF));
        assert(call("clear",(uint8_t[]){0,TAG_SENSE_LF},2).status == 500);
        assert(writes == before && factory_calls == 7);
    }
    records[0].size = 0;
    records[index_of(0x1105,TAG_SENSE_LF)].size = 8;
    assert(!tag_emulation_load_config() && !tag_emulation_config_trusted());
    memset(records, 0, sizeof(records));
    records[0].size = sizeof(factory_config);
    memcpy(records[0].data, &factory_config, sizeof(factory_config));
    assert(tag_emulation_load_config() && tag_emulation_config_trusted());
    memset(&slotConfig,0,sizeof(slotConfig));
    slotConfig.version = TAG_SLOT_CONFIG_CURRENT_VERSION;
    seed_pair(0,0x41);
    assert(tag_emulation_load_data());
}

static void nickname_revision_tests(void) {
    uint8_t side[] = {3,TAG_SENSE_LF};
    data_frame_tx_t *reply = cmd_processor_get_slot_tag_nick(1045,0,2,side);
    assert(reply->status == STATUS_SUCCESS && !reply->size);
    assert(cmd_processor_get_slot_tag_nick(1008,0,2,side)->status == STATUS_FLASH_READ_FAIL);
    uint8_t name[4] = {3,'L','a','b'};
    assert(fds_write_sync(0x1203,TAG_SENSE_LF,sizeof(name),name));
    read_failure = 0x1203;
    assert(cmd_processor_get_slot_tag_nick(1045,0,2,side)->status == STATUS_FLASH_READ_FAIL);
    read_failure = 0;
    reply = cmd_processor_get_slot_tag_nick(1045,0,2,side);
    assert(reply->status == STATUS_SUCCESS && reply->size == 3);
    records[index_of(0x1203,TAG_SENSE_LF)].data[0] = 4;
    assert(cmd_processor_get_slot_tag_nick(1045,0,2,side)->status == STATUS_FLASH_READ_FAIL);
    unsigned nick = index_of(0x1203,TAG_SENSE_LF);
    records[nick].data[0] = 3;
    duplicates[nick] = records[nick];
    assert(cmd_processor_get_slot_tag_nick(1045,0,2,side)->status == STATUS_FLASH_READ_FAIL);
    delete_error = 0x1203;
    assert(cmd_processor_delete_slot_tag_nick(1021,0,2,side)->status == STATUS_FLASH_WRITE_FAIL);
    delete_error = 0;
    duplicates[nick].data[1] ^= 1;
    for (unsigned order = 0; order < 2; order++) {
        reverse_records = order;
        unsigned prior = deletes;
        fail_delete_at = prior + 2; // a cut between generations must be unreachable
        assert(cmd_processor_delete_slot_tag_nick(1021,0,2,side)->status == STATUS_FLASH_WRITE_FAIL);
        assert(deletes == prior && records[nick].size && duplicates[nick].size);
        assert(cmd_processor_get_slot_tag_nick(1045,0,2,side)->status == STATUS_FLASH_READ_FAIL);
        fail_delete_at = 0;
    }
    reverse_records = false;
    duplicates[nick].size = 0; // explicit external resolution
    assert(cmd_processor_delete_slot_tag_nick(1021,0,2,side)->status == STATUS_SUCCESS);
    assert(cmd_processor_delete_slot_tag_nick(1021,0,2,side)->status == STATUS_FLASH_WRITE_FAIL);
    assert(cmd_processor_get_slot_tag_nick(1045,0,2,side)->status == STATUS_SUCCESS);
    assert(fds_delete_sync(0x1203,TAG_SENSE_LF));
    for (unsigned occupied = 0; occupied < 2; occupied++) {
        if (occupied) { seed_pair(3,0x42); seed_pair(4,0x42); }
        uint8_t plan[] = {0,3,TAG_SENSE_LF,0,occupied ? 100 : 0,0,100};
        uint8_t begin[] = {1,4,TAG_SENSE_LF,0,14,0,0,0,0};
        uint16_t length;
        unsigned before = writes;
        assert(slot_restore_request(plan,sizeof(plan),output,&length)==STATUS_SUCCESS);
        memcpy(begin+5,output,4);
        assert(slot_restore_request(begin,sizeof(begin),output,&length)==STATUS_BUSY);
        begin[1] = 3;
        begin[2] = TAG_SENSE_HF;
        assert(slot_restore_request(begin,sizeof(begin),output,&length)==STATUS_BUSY);
        begin[2] = TAG_SENSE_LF;
        for (unsigned failure = 0; failure < 2; failure++) {
            hash_failure = failure ? 0x1203 : 0x1103;
            assert(slot_restore_request(plan,sizeof(plan),output,&length)==STATUS_FLASH_READ_FAIL && !length);
            assert(slot_restore_request(begin,sizeof(begin),output,&length)==STATUS_BUSY);
            assert(raw_call("clear",(uint8_t[]){3,TAG_SENSE_LF,0,0,0,0},6).status==409);
        }
        hash_failure = 0;
        assert(slot_restore_request(begin,sizeof(begin),output,&length)==STATUS_SUCCESS);
        web_slots_reset();
        assert(writes == before);
    }
}

static void shutdown_hold_tests(void) {
    tag_emulation_sense_run();
    inject_field = true;
    assert(!hold_for_shutdown() && !slot_sense_held && !critical_depth);
    inject_field = g_is_tag_emulating = false;
    m_is_field_on = true;
    assert(!hold_for_shutdown() && !slot_sense_held);
    m_is_field_on = false;
    pending_hf = true;
    assert(!hold_for_shutdown() && !slot_sense_held);
    pending_hf = false;
    pending_lf = true;
    assert(!hold_for_shutdown() && !slot_sense_held);
    pending_lf = false;
    hf_buffer.buffer[300] ^= 1;
    lf_buffer.buffer[0] ^= 1;
    assert(hold_for_shutdown() && !critical_depth && !senses[1] && !senses[2]);
    rf_arrival(); // animation
    probe_rf = true; // HF, LF, config
    assert(prepare_system_off());
    probe_rf = false;
    arm_shutdown_wake();
    assert(comparator_ready && nfct.TASKS_SENSE && nfct.INTENCLR == 255 && lpcomp.INTENCLR == 15);
    rf_arrival(); // after verification, before system off
    assert(slot_sense_held && rf_probes == 5 && !rf_mutations);
    tag_emulation_sense_hold(false);
    assert(senses[1] && senses[2]);
    assert(hold_for_shutdown());
    lf_buffer.buffer[0] ^= 1;
    fail_at = writes + 1;
    assert(!prepare_system_off() && !slot_sense_held && senses[1] && senses[2]);
    fail_at = 0;
    g_is_low_battery_shutdown = g_is_tag_emulating = true;
    assert(hold_for_shutdown() && slot_sense_held);
    fail_at = writes + 1;
    assert(prepare_system_off());
    g_is_low_battery_shutdown = g_is_tag_emulating = false;
    fail_at = 0;
    tag_emulation_sense_hold(false);
    assert(tag_emulation_save());
}

static void clear_retry_tests(void) {
    for (unsigned sense = TAG_SENSE_LF; sense <= TAG_SENSE_HF; sense++) {
        for (unsigned path = 0; path < 3; path++) {
            uint8_t name[4] = {3,'L','a','b'};
            assert(fds_write_sync(0x1200,sense,4,name));
            assert(tag_emulation_save());
            unsigned loads_before = loads;
            fail_at = writes + 1; // configuration after the two deletes
            if (path) fail_second_write = writes + 2; // initial rollback also fails
            assert(call("clear",(uint8_t[]){0,sense},2).status==200 && output[1]==STATUS_FLASH_WRITE_FAIL);
            assert(loads == loads_before && !load_failed[sense]);
            assert(is_slot_enabled(0,sense) && fds_record_matches(0x1200,sense,4,name));
            assert(fds_is_exists(0x1100,sense) == !path);
            if (path) {
                // Disconnect cleanup must retain the pending rollback. Neither
                // serial dispatch nor a direct reload may touch the live pair.
                session = 1;
                session_source = API_SOURCE_HTTP;
                web_session_disconnect(session_source);
                web_session_poll();
                data_frame_disconnect(DATA_SOURCE_BLE);
                slot_serial_poll();
                assert(!session && slot_clear_pending());
                hf_buffer.buffer[300] ^= 1;
                lf_buffer.buffer[0] ^= 1;
                uint8_t hf = hf_buffer.buffer[300], lf = lf_buffer.buffer[0];
                dispatch_expect(DATA_CMD_HF14A_SNIFF,false);
                assert(!tag_emulation_load_data() && loads == loads_before);
                assert(!load_failed[1] && !load_failed[2]);
                assert(hf_buffer.buffer[300] == hf && lf_buffer.buffer[0] == lf);
                fail_at = writes + 1;
                assert(!tag_emulation_save() && slot_clear_pending());
                assert(hf_buffer.buffer[300] == hf && lf_buffer.buffer[0] == lf);
            }
            fail_at = fail_second_write = 0;
            if (path == 1) {
                assert(tag_emulation_change_slot(3,true));
                assert(tag_emulation_change_slot(0,true));
            } else {
                assert(hold_for_shutdown() && prepare_system_off());
                tag_emulation_sense_hold(false);
            }
            assert(!slot_clear_pending() && fds_is_exists(0x1100,sense));
            assert(records[index_of(0x1100,TAG_SENSE_HF)].data[300] == hf_buffer.buffer[300]);
            assert(records[index_of(0x1100,TAG_SENSE_LF)].data[0] == lf_buffer.buffer[0]);
            dispatch_expect(DATA_CMD_HF14A_SNIFF,true);
        }
    }
    // An inactive dump and its name have no authoritative copy in active RAM.
    for (unsigned fault = 2; fault <= 3; fault++) {
        uint8_t name[4] = {3,'A','B','C'};
        seed_pair(4,0x73);
        assert(fds_write_sync(0x1204,TAG_SENSE_LF,4,name) && tag_emulation_save());
        fail_at = writes + 1;
        fail_second_write = writes + fault;
        assert(call("clear",(uint8_t[]){4,TAG_SENSE_LF},2).status==200 && output[1]==STATUS_FLASH_WRITE_FAIL);
        web_slots_reset();
        assert(slot_clear_pending() && !tag_emulation_config_trusted());
        uint16_t size;
        assert(slot_snapshot_request((uint8_t[]){4,TAG_SENSE_LF},2,output,sizeof(output),&size)==STATUS_FLASH_READ_FAIL);
        fail_at = writes + 1;
        assert(!tag_emulation_change_slot(4,true) && slot_clear_pending());
        fail_at = fail_second_write = 0;
        assert(tag_emulation_change_slot(4,true) && !slot_clear_pending());
        assert(lf_buffer.buffer[0] == 0x73 && fds_record_matches(0x1204,TAG_SENSE_LF,4,name));
        assert(tag_emulation_change_slot(0,true));
    }
}

static void quarantine_retry_tests(void) {
    for (unsigned sense = TAG_SENSE_LF; sense <= TAG_SENSE_HF; sense++) {
        for (unsigned path = 0; path < 3; path++) {
            seed_pair(0,0x41);
            seed_pair(1,0x82);
            reject_loads[sense] = 2;
            assert(!tag_emulation_load_data() && load_failed[sense]);
            tag_emulation_sense_run();
            unsigned peer = sense == TAG_SENSE_HF ? TAG_SENSE_LF : TAG_SENSE_HF;
            assert(senses[peer] && !senses[sense]);
            unsigned offset = peer == TAG_SENSE_HF ? 300 : 0;
            uint8_t *healthy = peer == TAG_SENSE_HF ? hf_buffer.buffer : lf_buffer.buffer;
            healthy[offset] = 0x61;
            assert(!tag_emulation_save() && load_failed[sense]);
            assert(records[index_of(0x1100,peer)].data[offset] == 0x61);
            healthy[offset] = 0x62;
            unsigned before = loads;
            if (path == 0) assert(tag_emulation_save() && senses[sense]);
            if (path == 1) assert(tag_emulation_change_slot(1,true));
            if (path == 2) {
                assert(hold_for_shutdown() && prepare_system_off());
                assert(slot_sense_held && !senses[1] && !senses[2]);
                tag_emulation_sense_hold(false);
            }
            assert(loads == before + (path == 1 ? 3 : 1));
            assert(tag_emulation_images_ready() && records[index_of(0x1100,peer)].data[offset] == 0x62);
            if (path == 1) assert(tag_emulation_change_slot(0,true));
            assert(healthy[offset] == 0x62);
        }
    }
}

static void failed_second_clone_side(void) {
    assert(prepare_clone_side(5,TAG_TYPE_EM410X,TAG_SENSE_LF));
    lf_buffer.buffer[0] = 0x97;
    reject_loads[TAG_SENSE_HF] = 1;
    assert(!prepare_clone_side(5,TAG_TYPE_NTAG_213,TAG_SENSE_HF));
    assert(!slotConfig.slots[5].tag_hf && !load_failed[TAG_SENSE_HF]);
    assert(slotConfig.slots[5].tag_lf == TAG_TYPE_EM410X && tag_emulation_save());
    assert(tag_emulation_change_slot(0,true) && tag_emulation_change_slot(5,true));
    assert(lf_buffer.buffer[0] == 0x97 && tag_emulation_save());
}

static unsigned dispatch_slot_cmd(uint16_t cmd, handler_t handler, uint8_t *data, uint16_t size) {
    m_data_cmd_map[0].cmd = cmd;
    m_data_cmd_map[0].cmd_before = m_data_cmd_map[0].cmd_after = NULL;
    m_data_cmd_map[0].cmd_processor = handler;
    dispatch_status = 0;
    on_data_frame_received(cmd,0,size,data);
    m_data_cmd_map[0].cmd_before = m_data_cmd_map[0].cmd_after = m_data_cmd_map[0].cmd_processor = probe_handler;
    return dispatch_status;
}

static unsigned dispatch_reload(uint16_t cmd, uint8_t slot, tag_specific_type_t type) {
    uint8_t data[] = {slot, type >> 8, type};
    return dispatch_slot_cmd(cmd, cmd == DATA_CMD_SET_SLOT_TAG_TYPE ?
        cmd_processor_set_slot_tag_type : cmd_processor_set_slot_data_default, data, sizeof(data));
}

static void sensing_reload_tests(void) {
    web_slots_reset();
    mode = DEVICE_MODE_TAG;
    tag_emulation_set_slot(0);
    for (unsigned sense = TAG_SENSE_LF; sense <= TAG_SENSE_HF; sense++) {
        unsigned peer = sense == TAG_SENSE_HF ? TAG_SENSE_LF : TAG_SENSE_HF;
        tag_specific_type_t type = sense == TAG_SENSE_HF ? TAG_TYPE_NTAG_213 : TAG_TYPE_EM410X;
        for (unsigned cmd = 1004; cmd <= 1005; cmd++) {
            for (unsigned fault = 0; fault < 3; fault++) {
                tag_emulation_sense_end();
                seed_pair(0, 0x41);
                assert(tag_emulation_load_data());
                tag_emulation_sense_run();
                assert(senses[1] && senses[2]);
                hf_buffer.buffer[300] = 0xb1;
                lf_buffer.buffer[0] = 0xc2;
                uint16_t original_hf_crc = hf_crc, original_lf_crc = lf_crc;
                if (fault == 1) reject_loads[sense] = 2;
                if (fault == 2) {
                    if (cmd == 1005) fail_factory = factory_calls + 1;
                    else records[index_of(0x1100,sense)].size = 0;
                }
                paused_side = sense;
                unsigned result = dispatch_reload(cmd,0,type);
                paused_side = fail_factory = 0;
                assert(senses[peer] && slot_sense_requested[sense]);
                if (!fault) {
                    assert(result == STATUS_SUCCESS && senses[sense] && !load_failed[sense]);
                    assert((peer == TAG_SENSE_LF ? lf_buffer.buffer[0] == 0xc2 : hf_buffer.buffer[300] == 0xb1));
                    continue;
                }
                assert(result == (cmd == 1004 ? STATUS_FLASH_READ_FAIL : STATUS_FLASH_WRITE_FAIL));
                assert(!senses[sense] && load_failed[sense] && !tag_emulation_images_ready());
                tag_emulation_sense_run();
                assert(!senses[sense] && senses[peer]);
                assert(hf_crc == original_hf_crc && lf_crc == original_lf_crc);
                assert(hf_buffer.buffer[300] == 0xb1 && lf_buffer.buffer[0] == 0xc2);
                if (fault == 1) {
                    assert(!tag_emulation_save() && !senses[sense]);
                    assert(hf_buffer.buffer[300] == 0xb1 && lf_buffer.buffer[0] == 0xc2);
                }
                assert(tag_emulation_save() && senses[sense] && senses[peer]);
                assert(records[index_of(0x1100,TAG_SENSE_HF)].data[300] == 0xb1);
                assert(records[index_of(0x1100,TAG_SENSE_LF)].data[0] == 0xc2);
            }
        }
    }
    unsigned before = writes;
    dispatch_status = dispatch_calls = 0;
    m_data_cmd_map[0].cmd = 1005;
    on_data_frame_received(1005,0,3,(uint8_t[]){0,0,TAG_TYPE_HID_PROX});
    assert(dispatch_status == STATUS_INVALID_SLOT_TYPE && !dispatch_calls);
    assert(dispatch_reload(1005,0,TAG_TYPE_HID_PROX) == STATUS_INVALID_SLOT_TYPE);
    assert(writes == before && senses[1] && senses[2]);
    // An interrupted setup cannot save old bytes under a new protocol.
    assert(dispatch_reload(1004,0,TAG_TYPE_HID_PROX) == STATUS_SUCCESS);
    assert(!tag_emulation_save() && slotConfig.slots[0].tag_lf == TAG_TYPE_EM410X);
    assert(tag_emulation_save() && senses[TAG_SENSE_LF]);
    // A factory write can succeed while the new loader fails. Recovery
    // must keep the original live ID and its protocol together.
    lf_buffer.buffer[0] = 0xd6;
    assert(dispatch_reload(1004,0,TAG_TYPE_HID_PROX) == STATUS_SUCCESS);
    reject_loads[TAG_SENSE_LF] = 1;
    assert(dispatch_reload(1005,0,TAG_TYPE_HID_PROX) == STATUS_FLASH_WRITE_FAIL);
    assert(!senses[TAG_SENSE_LF] && senses[TAG_SENSE_HF]);
    assert(slotConfig.slots[0].tag_lf == TAG_TYPE_EM410X && lf_buffer.buffer[0] == 0xd6);
    assert(tag_emulation_save() && records[index_of(0x1100,TAG_SENSE_LF)].data[0] == 0xd6);
    assert(senses[TAG_SENSE_LF]);
    // A different native layout requires the 1005 step before RF can resume.
    assert(dispatch_reload(1004,0,TAG_TYPE_HID_PROX) == STATUS_SUCCESS);
    assert(!senses[TAG_SENSE_LF] && senses[TAG_SENSE_HF]);
    assert(dispatch_reload(1005,0,TAG_TYPE_HID_PROX) == STATUS_SUCCESS);
    assert(senses[TAG_SENSE_LF] && senses[TAG_SENSE_HF]);
    assert(tag_emulation_delete_data(0,TAG_SENSE_LF));
    // Legacy dump-only deletion leaves a physical name. Refuse until cleared.
    assert(dispatch_reload(1004,0,TAG_TYPE_EM410X) == STATUS_FLASH_READ_FAIL);
    assert(fds_delete_existing(0x1200,TAG_SENSE_LF));
    tag_emulation_sense_run();
    assert(dispatch_reload(1004,0,TAG_TYPE_EM410X) == STATUS_SUCCESS);
    assert(!senses[TAG_SENSE_LF] && !tag_emulation_images_ready());
    assert(dispatch_reload(1005,0,TAG_TYPE_EM410X) == STATUS_SUCCESS);
    assert(!senses[TAG_SENSE_LF] && tag_emulation_images_ready()); // still disabled
}

static void reset_factory_fixture(void) {
    tag_emulation_sense_end();
    web_slots_reset();
    assert(!slot_clear_pending());
    m_tag_type = TAG_TYPE_UNDEFINED;
    memset(records, 0, sizeof(records));
    memset(&slotConfig, 0, sizeof(slotConfig));
    memset(pending_type, 0, sizeof(pending_type));
    slotConfig.version = TAG_SLOT_CONFIG_CURRENT_VERSION;
    mode = DEVICE_MODE_TAG;
    seed_pair(0, 0x46);
    seed_pair(1, 0x59);
    assert(tag_emulation_load_data() && tag_emulation_save());
    tag_emulation_sense_run();
}

static void reload_persistent_pair(void) {
    tag_emulation_sense_end();
    memset(&slotConfig, 0, sizeof(slotConfig));
    memset(hf_words, 0, sizeof(hf_words));
    memset(lf_words, 0, sizeof(lf_words));
    memset(load_failed, 0, sizeof(load_failed));
    assert(tag_emulation_load_config() && tag_emulation_load_data());
    assert(!records[33].size && !slot_clear_pending());
    tag_emulation_sense_run();
}

static void blank_flash(void) {
    tag_emulation_sense_end();
    web_slots_reset();
    assert(!slot_clear_pending());
    mode = DEVICE_MODE_TAG;
    m_tag_type = TAG_TYPE_UNDEFINED;
    memset(records,0,sizeof(records));
    memset(duplicates,0,sizeof(duplicates));
    factory_calls = 0;
}

// Record order is intent baseline, canonical baseline, then LF/HF of slot 0,
// HF of slot 1 and LF of slot 2. The marker is removed last.
static void initialization_cut_tests(void) {
    const unsigned order[] = {34,0,1,2,4,5};
    for (unsigned after = 0; after <= 1; after++) {
        for (unsigned cut = 1; cut <= ARRAY_SIZE(order); cut++) {
            blank_flash();
            unsigned start = writes;
            track_boot = true;
            boot_writes = verified_baselines = 0;
            if (after) close_fault_at_write = start + cut;
            else fail_at = start + cut;
            assert(!tag_emulation_load_config() && !tag_emulation_config_trusted());
            assert(!prepare_clone_side(3,TAG_TYPE_EM410X,TAG_SENSE_LF));
            assert(boot_writes == cut && !memcmp(boot_order,order,cut*sizeof(*order)));
            assert(factory_calls == (cut <= 2 ? 0 : cut-2));
            for (unsigned i = 0; i < ARRAY_SIZE(order); i++)
                assert(!!records[order[i]].size == (i < cut-1+after));
            fail_at = close_fault_at_write = 0;
            if (!after) boot_writes--; // the rejected write is retried
            reload_persistent_pair();
            assert(boot_writes == ARRAY_SIZE(order) && !memcmp(boot_order,order,sizeof(order)));
            track_boot = false;
            assert(!records[34].size && !memcmp(&slotConfig,&factory_config,sizeof(slotConfig)));
            assert(fds_record_matches(0x1000,1,sizeof(slotConfig),(uint8_t *)&slotConfig));
            assert(writes == start + ARRAY_SIZE(order) + !after);
        }
    }
    for (unsigned after = 0; after <= 1; after++) {
        blank_flash();
        delete_error = after ? 0 : FDS_EMULATION_CONFIG_FILE_ID;
        fail_after_delete = after;
        assert(!tag_emulation_load_config() && !tag_emulation_config_trusted());
        assert(!!records[34].size == !after);
        delete_error = 0;
        unsigned before = writes;
        reload_persistent_pair();
        assert(writes == before && !records[34].size);
    }
    // Neither out-of-order data nor a changed baseline can be repaired by
    // writing through a hole in the expected sequence.
    for (unsigned altered = 0; altered < 2; altered++) {
        blank_flash();
        fail_factory = 1;
        assert(!tag_emulation_load_config());
        fail_factory = 0;
        if (altered) records[0].data[1] ^= 1;
        else seed(2,TAG_SENSE_LF,TAG_TYPE_EM410X,0x11);
        unsigned before = writes;
        assert(!tag_emulation_load_config() && writes == before && records[34].size);
    }
    // A valid Jablotron image and the EM410X default both occupy two words.
    // Refuse it on blank storage and at the first interrupted default.
    for (unsigned interrupted = 0; interrupted <= 1; interrupted++) {
        blank_flash();
        if (interrupted) {
            fail_factory = 1;
            assert(!tag_emulation_load_config() && records[0].size && records[34].size);
            fail_factory = 0;
        }
        seed(0,TAG_SENSE_LF,TAG_TYPE_JABLOTRON,0x23);
        unsigned before = writes, removed = deletes;
        assert(!tag_emulation_load_config() && !tag_emulation_config_trusted());
        assert(!tag_emulation_save() && writes == before && deletes == removed);
        assert(records[1].size == 8 && records[1].data[0] == 0x23);
    }
    blank_flash();
    assert(fds_write_sync(0x1200,TAG_SENSE_LF,4,(uint8_t[]){3,'o','l','d'}));
    assert(!tag_emulation_load_config() && !records[34].size && !records[0].size);
}

static void refuse_orphan(unsigned side) {
    uint16_t size;
    uint16_t incoming = side == TAG_SENSE_LF ? TAG_TYPE_EM410X : TAG_TYPE_MIFARE_1024;
    uint8_t plan[] = {0,3,side,0,0,incoming>>8,incoming};
    uint8_t begin[] = {1,3,side,0,14,0,0,0,0};
    revision_bytes(begin+5,3,side);
    unsigned before = writes, removed = deletes;
    assert(!tag_emulation_side_empty(3,side));
    assert(tag_emulation_first_empty_slot() == 4);
    assert(!prepare_clone_side(3,incoming,side));
    if (side == TAG_SENSE_LF) assert(!prepare_clone_side(3,TAG_TYPE_MIFARE_1024,TAG_SENSE_HF));
    else assert(!prepare_clone_side(3,TAG_TYPE_EM410X,TAG_SENSE_LF));
    assert(slot_restore_request(plan,sizeof(plan),output,&size) == STATUS_BUSY);
    assert(slot_restore_request(begin,sizeof(begin),output,&size) == STATUS_BUSY);
    assert(call("begin",(uint8_t[]){3,side,0,14},4).status == 409);
    assert(writes == before && deletes == removed);
}

static void orphan_recheck_tests(void) {
    // An orphan can also appear after BEGIN. Exercise the full serial upload.
    blank_flash();
    reload_persistent_pair();
    uint8_t begin[] = {1,3,TAG_SENSE_LF,0,14,0,0,0,0};
    uint8_t chunk[] = {2,0,0,0,0,0,0,1,0,100,5,0,5,0,0,0,1,2,3,4,5};
    uint8_t commit[] = {3,0,0,0,0,0,0};
    uint16_t length;
    revision_bytes(begin+5,3,TAG_SENSE_LF);
    assert(slot_restore_request(begin,sizeof(begin),output,&length) == STATUS_SUCCESS);
    memcpy(chunk+1,output,4);
    memcpy(commit+1,output,4);
    assert(slot_restore_request(chunk,sizeof(chunk),output,&length) == STATUS_SUCCESS);
    assert(lf_tag_jablotron_data_factory(3,TAG_TYPE_JABLOTRON));
    unsigned before = writes;
    assert(slot_restore_request(commit,sizeof(commit),output,&length) == STATUS_BUSY);
    refuse_orphan(TAG_SENSE_LF);
    assert(writes == before && records[index_of(0x1103,TAG_SENSE_LF)].data[0] == 1);

    blank_flash();
    reload_persistent_pair();
    assert(save_clone_name(3,TAG_SENSE_HF));
    refuse_orphan(TAG_SENSE_HF);
    assert(!save_clone_name(3,TAG_SENSE_HF));
    // Even when the requested side is clear, a second button append skips
    // the whole partially populated slot.
    assert(prepare_clone_side(tag_emulation_first_empty_slot(),TAG_TYPE_EM410X,TAG_SENSE_LF));
    assert(tag_emulation_get_slot() == 4 && records[index_of(0x1203,TAG_SENSE_HF)].size);
    blank_flash();
    reload_persistent_pair();
    read_failure = 0x1103;
    refuse_orphan(TAG_SENSE_LF);
    read_failure = 0x1203;
    refuse_orphan(TAG_SENSE_HF);
    read_failure = 0;
}

static void factory_vacancy_tests(void) {
    const tag_specific_type_t types[] = {/* FACTORY_TYPES */};
    const test_record_t orphan = {.size = 8, .data = {9,8,7,6,5}};
    for (size_t i = 0; i < sizeof(types)/sizeof(*types); i++) {
        reset_factory_fixture();
        tag_specific_type_t type = types[i];
        unsigned side = get_sense_type_from_tag_type(type);
        unsigned dump = index_of(0x1103,side), nick = index_of(0x1203,side);
        unsigned before = writes, removed = deletes;
        for (unsigned j = 0; j < 2; j++) {
            unsigned conflict = j ? nick : dump;
            records[conflict] = orphan;
            assert(dispatch_reload(1004,3,type) == STATUS_FLASH_READ_FAIL);
            assert(!slot_factory_begin(3,side) && !factory(3,type));
            records[conflict].size = 0;
            assert(dispatch_reload(1004,3,type) == STATUS_SUCCESS);
            records[conflict] = orphan;
            assert(dispatch_reload(1005,3,type) == STATUS_INVALID_SLOT_TYPE);
            assert(!memcmp(&records[conflict],&orphan,sizeof(orphan)));
            assert(writes == before && deletes == removed && !records[33].size);
            records[conflict].size = 0;
        }
        // A conflicting record appears after the undo was persisted, at the
        // last create-only lookup. Neither rollback nor boot may remove it.
        assert(dispatch_reload(1004,3,type) == STATUS_SUCCESS);
        conflict_file = 0x1103;
        appears_before_create = &orphan;
        assert(dispatch_reload(1005,3,type) == STATUS_FLASH_WRITE_FAIL);
        assert(!appears_before_create && records[33].size && slot_clear_pending());
        conflict_file = 0;
        test_record_t journal = records[33];
        assert(!tag_emulation_save() && !tag_emulation_config_trusted());
        tag_emulation_sense_end();
        assert(!tag_emulation_load_config() && !tag_emulation_save());
        assert(!memcmp(&records[33],&journal,sizeof(journal)) &&
               !memcmp(&records[dump],&orphan,sizeof(orphan)) && deletes == removed);
        records[dump].size = 0; // simulate operator resolving conflict
        reload_persistent_pair();
        assert(dispatch_reload(1004,3,type) == STATUS_SUCCESS);
        assert(dispatch_reload(1005,3,type) == STATUS_SUCCESS && records[dump].size && !records[33].size);
    }

    // A configured side missing only its dump can be explicitly repaired.
    reset_factory_fixture();
    assert(fds_delete_existing(0x1101,TAG_SENSE_LF));
    assert(fds_write_sync(0x1201,TAG_SENSE_LF,4,(uint8_t[]){3,'o','l','d'}));
    assert(dispatch_reload(1004,1,TAG_TYPE_EM410X) == STATUS_SUCCESS);
    assert(dispatch_reload(1005,1,TAG_TYPE_EM410X) == STATUS_SUCCESS);
    assert(fds_record_matches(0x1201,TAG_SENSE_LF,4,(uint8_t[]){3,'o','l','d'}));

    // The original create was ours, but a different record appears during
    // the subsequent configuration rollback. Retain it and the undo record.
    reset_factory_fixture();
    assert(slot_factory_begin(3,TAG_SENSE_LF));
    assert(lf_tag_em410x_data_factory(3,TAG_TYPE_EM410X));
    records[0].data[0] ^= 1;
    unsigned late = index_of(0x1103,TAG_SENSE_LF);
    conflict_on_config = late;
    assert(!slot_factory_finish(false) && !tag_emulation_save());
    assert(!records[late].size && duplicates[late].data[0] == 0xac && duplicates[late].size && records[33].size);
    duplicates[late].size = 0;
    assert(tag_emulation_save() && !records[33].size);

    // A later generation (even byte-identical) is not ours to roll back.
    for (unsigned fault = 0; fault < 4; fault++) {
        reset_factory_fixture();
        unsigned dump = index_of(0x1103,TAG_SENSE_LF), nick = index_of(0x1203,TAG_SENSE_LF);
        assert(slot_factory_begin(3,TAG_SENSE_LF));
        assert(lf_tag_em410x_data_factory(3,TAG_TYPE_EM410X));
        unsigned removed = deletes;
        if (fault == 1 || fault == 2) duplicates[dump] = records[dump];
        if (fault == 1) records[dump].size = 0;
        if (fault == 3) records[nick] = orphan;
        if (!fault) {
            assert(slot_factory_finish(false) && !records[dump].size && !records[33].size);
        } else {
            assert(!slot_factory_finish(true) && !slot_factory_finish(false) && !tag_emulation_save());
            assert(deletes == removed && records[33].size);
            assert(fault == 3 ? records[nick].size && records[dump].size : duplicates[dump].size);
            duplicates[dump].size = records[nick].size = 0;
            assert(tag_emulation_save() && !records[33].size && !records[dump].size);
        }
    }
}

static void restore_for_clear(bool named) {
    uint8_t plan[] = {0,3,TAG_SENSE_LF,0,0,0,100};
    uint8_t begin[] = {1,3,TAG_SENSE_LF,0,14,0,0,0,0};
    uint8_t chunk[] = {2,0,0,0,0,0,0,1,0,100,5,0,5,0,0,0,1,2,3,4,5};
    uint8_t commit[] = {3,0,0,0,0,1,named ? 3 : 0,'a','b','c'};
    uint16_t length;
    assert(slot_restore_request(plan,sizeof(plan),output,&length) == STATUS_SUCCESS);
    memcpy(begin+5,output,4);
    assert(slot_restore_request(begin,sizeof(begin),output,&length) == STATUS_SUCCESS);
    memcpy(chunk+1,output,4);
    memcpy(commit+1,output,4);
    assert(slot_restore_request(chunk,sizeof(chunk),output,&length) == STATUS_SUCCESS);
    assert(slot_restore_request(commit,named ? 10 : 7,output,&length) == STATUS_SUCCESS);
}

static void checked_clear_tests(void) {
    unsigned dump = index_of(0x1103,TAG_SENSE_LF), nick = index_of(0x1203,TAG_SENSE_LF);
    uint8_t clear[] = {3,TAG_SENSE_LF,1}, query[] = {3,TAG_SENSE_LF,0}, vacant;
    uint16_t length;
    for (unsigned side = TAG_SENSE_LF; side <= TAG_SENSE_HF; side++) {
        reset_factory_fixture();
        mode = DEVICE_MODE_READER;
        unsigned peer = side == TAG_SENSE_HF ? TAG_SENSE_LF : TAG_SENSE_HF;
        unsigned opposite = index_of(0x1100,peer);
        test_record_t image = records[opposite];
        assert(fds_write_sync(0x1200,peer,4,(uint8_t[]){3,'o','l','d'}));
        uint8_t request[] = {0,side,1};
        g_is_tag_emulating = true;
        assert(slot_clear_request(request,3,&vacant,&length) == STATUS_BUSY);
        g_is_tag_emulating = false;
        assert(slot_clear_request(request,3,&vacant,&length) == STATUS_SUCCESS);
        assert(tag_emulation_side_empty(0,side) && !is_slot_enabled(0,side));
        assert(!memcmp(&records[opposite],&image,sizeof(image)) && is_slot_enabled(0,peer));
        assert(fds_record_matches(0x1200,peer,4,(uint8_t[]){3,'o','l','d'}));
    }
    for (unsigned named = 0; named < 2; named++) {
        blank_flash();
        reload_persistent_pair();
        mode = DEVICE_MODE_READER;
        restore_for_clear(named);
        test_record_t image = records[dump], name = records[nick];
        assert(name.size && name.data[0] == (named ? 3 : 0));
        for (unsigned fault = 0; fault < 10; fault++) {
            unsigned before = deletes;
            if (fault < 4) {
                reverse_records = fault & 1;
                unsigned index = fault < 2 ? nick : dump;
                duplicates[index] = records[index];
            } else if (fault < 6) read_failure = fault == 4 ? 0x1103 : 0x1203;
            else if (fault < 8) fail_delete_at = before + fault - 5;
            else if (fault == 8) fail_at = writes + 1;
            else residual_dump = true;
            assert(cmd_processor_slot_clear_checked(1046,0,sizeof(clear),clear)->status == STATUS_FLASH_WRITE_FAIL);
            if (fault < 6) assert(deletes == before);
            duplicates[nick].size = duplicates[dump].size = 0;
            reverse_records = residual_dump = false;
            fail_delete_at = read_failure = fail_at = 0;
            assert(!memcmp(&records[dump],&image,sizeof(image)) && !memcmp(&records[nick],&name,sizeof(name)));
            assert(slotConfig.slots[3].tag_lf == TAG_TYPE_EM410X && is_slot_enabled(3,TAG_SENSE_LF));
            assert(slot_clear_request(query,3,&vacant,&length) == STATUS_SUCCESS && !vacant && length == 1);
        }
        // A conflicting record races the rollback after configuration failure.
        fail_at = writes + 1;
        conflict_file = 0x1103;
        const test_record_t orphan = {.size=8, .data={0x59}};
        appears_before_create = &orphan;
        assert(slot_clear_request(clear,3,&vacant,&length) == STATUS_FLASH_WRITE_FAIL);
        fail_at = conflict_file = 0;
        assert(!appears_before_create && slot_clear_pending() && !tag_emulation_save());
        assert(!memcmp(&records[dump],&orphan,sizeof(orphan)));
        records[dump].size = 0;
        assert(tag_emulation_save() && !memcmp(&records[dump],&image,sizeof(image)));
        for (unsigned cycle = 0; cycle < 2; cycle++) {
            assert(cmd_processor_slot_clear_checked(1046,0,sizeof(clear),clear)->status == STATUS_SUCCESS);
            assert(slot_clear_request(query,3,&vacant,&length) == STATUS_SUCCESS && vacant && length == 1);
            assert(!records[nick].size && !records[dump].size && !is_slot_enabled(3,TAG_SENSE_LF));
            assert(cmd_processor_delete_slot_tag_nick(1021,0,2,clear)->status == STATUS_FLASH_WRITE_FAIL);
            reload_persistent_pair();
            mode = DEVICE_MODE_READER;
            assert(tag_emulation_first_empty_slot() == 3);
            if (!cycle) restore_for_clear(named);
        }
        assert(prepare_clone_side(3,TAG_TYPE_EM410X,TAG_SENSE_LF) && save_clone_name(3,TAG_SENSE_LF));
        assert(tag_emulation_save() && records[nick].size && records[dump].size);
    }
}

static void first_boot_append_tests(void) {
    initialization_cut_tests();
    orphan_recheck_tests();

    // No explicit SAVE_SLOTS before the first button action. Interrupt both
    // side orders before selection, after loading, at each name, before
    // configuration persistence and after the completed append.
    for (unsigned first = TAG_SENSE_LF; first <= TAG_SENSE_HF; first++) {
        for (unsigned cut = 0; cut <= 6; cut++) {
            blank_flash();
            assert(tag_emulation_load_config() && tag_emulation_load_data());
            assert(fds_record_matches(0x1000,1,sizeof(factory_config),(const uint8_t *)&factory_config));
            mode = DEVICE_MODE_READER;
            for (unsigned n = 0; n < 2; n++) {
                unsigned side = n ? TAG_SENSE_LF + TAG_SENSE_HF - first : first;
                tag_specific_type_t type = side == TAG_SENSE_LF ? TAG_TYPE_EM410X : TAG_TYPE_MIFARE_1024;
                if (cut == 0) {
                    assert(tag_emulation_factory_blank(3,type));
                    break;
                }
                assert(prepare_clone_side(3,type,side));
                if (cut == 1 + 2*n) break;
                if (side == TAG_SENSE_LF) lf_buffer.buffer[0] = 0xa7;
                else hf_buffer.buffer[300] = 0xd1;
                assert(save_clone_name(3,side));
                if (cut == 2 + 2*n) break;
            }
            if (cut == 5) assert(tag_emulation_save_data());
            if (cut == 6) assert(tag_emulation_save());
            unsigned before = writes, removed = deletes;
            mode = DEVICE_MODE_TAG;
            reload_persistent_pair();
            assert(writes == before && deletes == removed);
            assert(records[index_of(0x1103,first)].size);
            if (cut < 6) {
                assert(!memcmp(&slotConfig,&factory_config,sizeof(slotConfig)));
                test_record_t orphan = records[index_of(0x1103,first)];
                refuse_orphan(first);
                assert(prepare_clone_side(tag_emulation_first_empty_slot(),TAG_TYPE_EM410X,TAG_SENSE_LF));
                assert(tag_emulation_get_slot() == 4);
                assert(!memcmp(&orphan,&records[index_of(0x1103,first)],sizeof(orphan)));
            } else assert(slotConfig.active_slot == 3 && lf_buffer.buffer[0] == 0xa7 && hf_buffer.buffer[300] == 0xd1);
        }
    }
    // A pre-existing unclassified dump is never erased to synthesize defaults.
    blank_flash();
    seed(3,TAG_SENSE_LF,TAG_TYPE_EM410X,0x73);
    unsigned before = writes, removed = deletes;
    assert(!tag_emulation_load_config() && !records[0].size);
    assert(writes == before && deletes == removed && records[index_of(0x1103,TAG_SENSE_LF)].data[0] == 0x73);
    blank_flash();
    reload_persistent_pair();
}

static void journal_generation_tests(void) {
    const unsigned undo = index_of(FDS_FACTORY_UNDO_FILE_ID, FDS_FACTORY_UNDO_RECORD_KEY);
    // Refuse a conflicting record discovered after the initial absence check.
    reset_factory_fixture();
    assert(slot_factory_begin(1,TAG_SENSE_LF));
    test_record_t conflict = records[undo];
    assert(slot_factory_finish(false));
    unsigned prior_deletes = deletes;
    appears_before_create = &conflict;
    assert(!slot_factory_begin(0,TAG_SENSE_LF) && slot_clear_pending());
    assert(!tag_emulation_save() && deletes == prior_deletes);
    assert(!memcmp(&conflict,&records[undo],sizeof(conflict)));
    reload_persistent_pair();
    // Our write was acknowledged, but only a different journal survived
    // until readback. Neither immediate cleanup nor a retry owns that ID.
    reset_factory_fixture();
    prior_deletes = deletes;
    replaces_created_journal = &conflict;
    assert(!slot_factory_begin(0,TAG_SENSE_LF) && slot_clear_pending());
    assert(!replaces_created_journal && !records[undo].size && !tag_emulation_save());
    assert(deletes == prior_deletes && !memcmp(&duplicates[undo],&conflict,sizeof(conflict)));
    duplicates[undo].size = 0;
    assert(tag_emulation_save() && !slot_clear_pending() && deletes == prior_deletes);

    // A failed close and failed first deletion leave a cleanup retry.
    // A replacement with identical bytes still belongs to another writer.
    reset_factory_fixture();
    close_fault_at_write = writes + 1;
    fail_delete_at = deletes + 1;
    assert(!slot_factory_begin(0,TAG_SENSE_LF) && slot_clear_pending());
    assert(records[undo].size && deletes == fail_delete_at);
    close_fault_at_write = fail_delete_at = 0;
    test_record_t acknowledged = records[undo];
    duplicates[undo] = acknowledged;
    records[undo].size = 0;
    prior_deletes = deletes;
    assert(!tag_emulation_save() && slot_clear_pending() && deletes == prior_deletes);
    assert(!memcmp(&duplicates[undo],&acknowledged,sizeof(acknowledged)));
    duplicates[undo].size = 0;
    records[undo] = acknowledged;
    assert(tag_emulation_save() && !slot_clear_pending() && !records[undo].size);
    assert(deletes == prior_deletes + 1);

    const unsigned dump = index_of(0x1100,TAG_SENSE_LF);
    for (unsigned order = 0; order < 2; order++) {
        for (unsigned fault = 0; fault < 5; fault++) {
            reset_factory_fixture();
            assert(slot_factory_begin(1,TAG_SENSE_LF));
            test_record_t different = records[undo];
            assert(slot_factory_finish(false));
            assert(slot_factory_begin(0,TAG_SENSE_LF));
            test_record_t original = records[undo];
            seed(0,TAG_SENSE_LF,TAG_TYPE_JABLOTRON,0x39);
            assert(write_slot_config(&slotConfig));
            unsigned before = writes, removed = deletes;
            // A failed close on the live journal must never enqueue an update.
            read_failure = FDS_FACTORY_UNDO_FILE_ID;
            duplicate_at = writes + 1;
            assert(!slot_factory_finish(false));
            assert(writes == before && deletes == removed && !duplicates[undo].size);
            assert(!memcmp(&records[undo],&original,sizeof(original)));
            read_failure = duplicate_at = 0;

            // Simulate an interrupted old-firmware rewrite. Reverse the SDK
            // iterator itself so the surviving record ID changes with order.
            reverse_records = order;
            duplicates[undo] = fault == 4 ? different : original;
            if (fault == 0) second_lookup_error = FDS_FACTORY_UNDO_FILE_ID;
            if (fault == 1) delete_error = FDS_FACTORY_UNDO_FILE_ID;
            if (fault == 2) fail_after_delete = true;
            if (fault == 3) residual_dump = true;
            tag_emulation_sense_end();
            assert(!tag_emulation_load_config() && !tag_emulation_config_trusted());
            assert(writes == before && records[dump].data[0] == 0x39);
            if (fault == 0 || fault == 4) assert(deletes == removed);
            if (fault != 2) assert(records[undo].size && duplicates[undo].size);
            if (fault == 4) {
                assert(!tag_emulation_save() && deletes == removed && writes == before);
                duplicates[undo] = original; // external resolution of conflicting valid journals
            }
            second_lookup_error = delete_error = 0;
            residual_dump = false;
            // Stop once the duplicates have been reduced to a verified
            // single copy. Power loss here must still leave a usable undo.
            fail_at = writes + 1;
            assert(!tag_emulation_save() && !tag_emulation_config_trusted());
            assert(!!records[undo].size == !order && !!duplicates[undo].size == order);
            assert(fds_record_matches(FDS_FACTORY_UNDO_FILE_ID,1,original.size,original.data));
            fail_at = 0;
            reload_persistent_pair();
            assert(!duplicates[undo].size && !records[undo].size);
            assert(slotConfig.slots[0].tag_lf == TAG_TYPE_EM410X && lf_buffer.buffer[0] == 0x46);
            reverse_records = false;
        }
    }
}

static void duplicate_delete_tests(void) {
    for (unsigned order = 0; order < 2; order++) {
        for (unsigned side = TAG_SENSE_LF; side <= TAG_SENSE_HF; side++) {
            reset_factory_fixture();
            unsigned index = index_of(0x1100,side);
            duplicates[index] = records[index];
            unsigned offset = side == TAG_SENSE_LF ? 0 : 300;
            duplicates[index].data[offset] = 0xba;
            reverse_records = order;
            unsigned before = deletes;
            uint8_t request[] = {0,side};
            for (unsigned fault = 0; fault <= 2; fault++) {
                // Refusal precedes even the first delete, so a cut between
                // generations cannot leave an arbitrary survivor.
                fail_delete_at = fault ? before + fault : 0;
                assert(cmd_processor_delete_slot_sense_type(1024,0,2,request)->status == STATUS_FLASH_WRITE_FAIL);
                assert(deletes == before && tag_emulation_config_trusted() && is_slot_enabled(0,side));
                assert(records[index].size && duplicates[index].size);
            }
            fail_delete_at = 0;
            assert(!tag_emulation_save() && tag_emulation_load_config());
            assert(!tag_emulation_load_data() && load_failed[side]);
            assert(is_slot_enabled(0,side) && !tag_emulation_save() && deletes == before);
            assert(records[index].data[offset] == 0x46 && duplicates[index].data[offset] == 0xba);
            reverse_records = false;
            duplicates[index].size = 0; // fixture cleanup
        }
    }
}

static void factory_rollback_tests(void) {
    for (unsigned change = 0; change <= 1; change++) {
        for (unsigned fault = 0; fault < 8; fault++) {
            reset_factory_fixture();
            unsigned index = index_of(0x1100,TAG_SENSE_HF);
            m_tag_type = TAG_TYPE_NTAG_213;
            m_tag_information = (void *)hf_words;
            m_tag_information->config.mode_block_write = NFC_TAG_MF0_NTAG_WRITE_SHADOW;
            uint16_t size = records[index].size;
            assert(fds_write_sync(0x1100,TAG_SENSE_HF,size,hf_words));
            assert(tag_emulation_load_data());
            uint8_t original[4500];
            memcpy(original,records[index].data,size);
            tag_slot_config_t committed = slotConfig;
            tag_specific_type_t target = change ? TAG_TYPE_MIFARE_1024 : TAG_TYPE_NTAG_213;
            assert(dispatch_reload(1004,0,target) == STATUS_SUCCESS);
            // A shadow edit may differ from the persisted bytes.
            hf_buffer.buffer[300] = 0xe1;
            assert(nfc_tag_mf0_ntag_data_savecb(m_tag_type,&hf_buffer) == 0);
            unsigned before = writes;
            if (fault < 3) reject_loads[TAG_SENSE_HF] = 1;
            if (fault == 1 || fault == 2) fail_at = before + 3; // rollback dump
            if (fault == 3) corrupt_at = before + 3; // configuration readback
            if (fault == 4) delete_error = FDS_FACTORY_UNDO_FILE_ID;
            if (fault == 5) fail_at = before + 1; // no journal, no factory write
            if (fault == 6) fail_after_delete = true; // delete succeeded, final lookup failed
            if (fault == 7) corrupt_at = before + 1; // journal readback
            assert(dispatch_reload(1005,0,target) == STATUS_FLASH_WRITE_FAIL);
            if (fault == 5 || fault == 7) assert(writes == before + 1);
            assert(!senses[TAG_SENSE_HF] && senses[TAG_SENSE_LF]);
            assert(hf_buffer.buffer[300] == 0xe1 && !memcmp(&committed,&slotConfig,sizeof(committed)));
            fail_at = delete_error = corrupt_at = 0;
            if (fault == 1 || fault == 2) {
                assert(records[33].size && slot_clear_pending() && !tag_emulation_config_trusted());
                assert(records[index].size != size || memcmp(original,records[index].data,size));
                web_slots_reset();
                assert(dispatch_reload(1004,0,TAG_TYPE_NTAG_213) == STATUS_FLASH_READ_FAIL);
                assert(hf_buffer.buffer[300] == 0xe1 && !senses[TAG_SENSE_HF]);
                lf_buffer.buffer[0] = 0xab;
                fail_at = writes + 1;
                assert(!tag_emulation_save() && !senses[TAG_SENSE_HF] && slot_clear_pending());
                assert(records[index_of(0x1100,TAG_SENSE_LF)].data[0] == 0xab);
                fail_at = 0;
            }
            if (fault != 2 && fault != 4) {
                assert(tag_emulation_save() && senses[TAG_SENSE_HF]);
                assert(hf_buffer.buffer[300] == 0xe1 && !records[33].size);
            }
            // A reboot must recover from FDS alone, even if power failed
            // before the previous rollback or its final deletion completed.
            reload_persistent_pair();
            assert(!memcmp(&committed,&slotConfig,sizeof(committed)));
            assert(fds_record_matches(0x1100,TAG_SENSE_HF,size,original));
            assert(!memcmp(original,hf_words,size) && hf_buffer.buffer[300] != 0xe1);
            if (fault == 1 || fault == 2) assert(lf_buffer.buffer[0] == 0xab);
        }
    }
    m_tag_type = TAG_TYPE_UNDEFINED;
    reset_factory_fixture();
    // Simulate loss of power between the configuration write and commit.
    // A corrupt undo record must prevent either image from being exposed.
    tag_slot_config_t old_config = slotConfig;
    assert(slot_factory_begin(0,TAG_SENSE_LF));
    seed(0,TAG_SENSE_LF,TAG_TYPE_JABLOTRON,0x38);
    assert(write_slot_config(&slotConfig));
    records[33].data[0] ^= 1;
    assert(!tag_emulation_load_config() && !tag_emulation_config_trusted());
    assert(!tag_emulation_load_data() && !tag_emulation_save() && records[33].size);
    records[33].data[0] ^= 1;
    reload_persistent_pair();
    assert(!memcmp(&slotConfig,&old_config,sizeof(old_config)) && lf_buffer.buffer[0] == 0x46);

    // Equal-size, different protocol. The old EM410X bytes are not a Jablotron image.
    assert(dispatch_reload(1004,0,TAG_TYPE_JABLOTRON) == STATUS_SUCCESS);
    assert(slotConfig.slots[0].tag_lf == TAG_TYPE_EM410X && !senses[TAG_SENSE_LF]);
    reject_loads[TAG_SENSE_LF] = 1;
    assert(dispatch_reload(1005,0,TAG_TYPE_JABLOTRON) == STATUS_FLASH_WRITE_FAIL);
    reload_persistent_pair();
    assert(slotConfig.slots[0].tag_lf == TAG_TYPE_EM410X && lf_buffer.buffer[0] == 0x46);
}

static void staged_identity_tests(void) {
    reset_factory_fixture();
    tag_slot_config_t original = slotConfig;
    assert(dispatch_reload(1004,1,TAG_TYPE_JABLOTRON) == STATUS_SUCCESS);
    assert(!memcmp(&original,&slotConfig,sizeof(original)));
    assert(!tag_emulation_save() && tag_emulation_save());
    assert(fds_record_matches(FDS_EMULATION_CONFIG_FILE_ID,1,sizeof(original),(uint8_t *)&original));
    assert(dispatch_reload(1005,1,TAG_TYPE_JABLOTRON) == STATUS_INVALID_SLOT_TYPE);
    // A separate, verified 1044 commit must only persist its own destination.
    assert(dispatch_reload(1004,0,TAG_TYPE_JABLOTRON) == STATUS_SUCCESS);
    assert(dispatch_reload(1004,1,TAG_TYPE_MIFARE_1024) == STATUS_SUCCESS);
    assert(!senses[TAG_SENSE_LF] && senses[TAG_SENSE_HF]);
    type2_flag_restore_test();
    assert(!senses[TAG_SENSE_LF] && slotConfig.slots[0].tag_lf == TAG_TYPE_EM410X);
    original.slots[7].tag_hf = TAG_TYPE_MF0UL11;
    original.slots[7].enabled_hf = true;
    assert(fds_record_matches(FDS_EMULATION_CONFIG_FILE_ID,1,sizeof(original),(uint8_t *)&original));
    reload_persistent_pair();
    assert(!memcmp(&slotConfig,&original,sizeof(original)));
    // Inactive 1005 publishes only after a real factory write and readback.
    assert(dispatch_reload(1004,1,TAG_TYPE_JABLOTRON) == STATUS_SUCCESS);
    assert(dispatch_reload(1005,1,TAG_TYPE_JABLOTRON) == STATUS_SUCCESS);
    assert(slotConfig.slots[1].tag_lf == TAG_TYPE_JABLOTRON && lf_buffer.buffer[0] == 0x46);
    reload_persistent_pair();
    assert(slotConfig.slots[1].tag_lf == TAG_TYPE_JABLOTRON);
    assert(tag_emulation_change_slot(1,true) && lf_buffer.buffer[0] == 0x01);

    reset_factory_fixture();
    reject_loads[TAG_SENSE_LF] = 1;
    assert(!tag_emulation_load_data());
    tag_emulation_sense_run();
    unsigned before = loads;
    assert(dispatch_reload(1004,0,TAG_TYPE_JABLOTRON) == STATUS_SUCCESS);
    tag_emulation_sense_run();
    assert(!senses[TAG_SENSE_LF] && loads == before && !tag_emulation_images_ready());
    assert(slotConfig.slots[0].tag_lf == TAG_TYPE_EM410X);
    assert(!tag_emulation_save() && senses[TAG_SENSE_LF]);
    assert(slotConfig.slots[0].tag_lf == TAG_TYPE_EM410X && lf_buffer.buffer[0] == 0x46);
    assert(dispatch_reload(1005,0,TAG_TYPE_JABLOTRON) == STATUS_INVALID_SLOT_TYPE);
    reject_loads[TAG_SENSE_LF] = 1;
    assert(!tag_emulation_load_data());
    assert(dispatch_reload(1004,0,TAG_TYPE_JABLOTRON) == STATUS_SUCCESS && !senses[TAG_SENSE_LF]);
    assert(dispatch_reload(1005,0,TAG_TYPE_JABLOTRON) == STATUS_SUCCESS);
    assert(slotConfig.slots[0].tag_lf == TAG_TYPE_JABLOTRON && lf_buffer.buffer[0] == 0x01);
    assert(senses[TAG_SENSE_LF] && tag_emulation_images_ready());
    reload_persistent_pair();
    assert(slotConfig.slots[0].tag_lf == TAG_TYPE_JABLOTRON && lf_buffer.buffer[0] == 0x01);
}

static void inactive_type2_factory_test(void) {
    reset_factory_fixture();
    m_tag_type = TAG_TYPE_NTAG_213;
    m_tag_information = (void *)hf_words;
    hf_buffer.buffer[300] = 0xcc;
    tag_specific_type_t targets[] = {TAG_TYPE_MF0UL11, TAG_TYPE_NTAG_210, TAG_TYPE_NTAG_212, TAG_TYPE_NTAG_215};
    uint8_t sizes[] = {0x0b, 0x0b, 0x0e, 0x11};
    for (unsigned i = 0; i < sizeof(sizes); i++) {
        tag_specific_type_t target = targets[i];
        assert(dispatch_reload(1004,1,target) == STATUS_SUCCESS);
        assert(dispatch_reload(1005,1,target) == STATUS_SUCCESS);
        assert(m_tag_type == TAG_TYPE_NTAG_213 && hf_buffer.buffer[300] == 0xcc);
        assert(slotConfig.slots[1].tag_hf == target);
        uint32_t saved[1125];
        uint16_t length = sizeof(saved);
        assert(fds_read_sync(0x1101,TAG_SENSE_HF,&length,(uint8_t *)saved));
        nfc_tag_mf0_ntag_information_t *image = (void *)saved;
        int page = get_version_page_by_tag_type(target);
        assert(image->memory[page+1][2] == sizes[i]);
        assert(image->memory[2][2] == (i ? 0x0f : 0));
        assert(get_signature_page_by_tag_type(target) == page + PAGES_PER_VERSION);
    }
    m_tag_type = TAG_TYPE_UNDEFINED;
    reload_persistent_pair();
    assert(tag_emulation_change_slot(1,true) && slotConfig.slots[1].tag_hf == TAG_TYPE_NTAG_215);
}

static void retry_dirty_reload_tests(void) {
    for (unsigned sense = TAG_SENSE_LF; sense <= TAG_SENSE_HF; sense++) {
        reset_factory_fixture();
        tag_specific_type_t type = sense == TAG_SENSE_LF ? TAG_TYPE_EM410X : TAG_TYPE_NTAG_213;
        hf_buffer.buffer[300] = 0xcd;
        lf_buffer.buffer[0] = 0x85;
        reject_loads[sense] = 1;
        assert(dispatch_reload(1004,0,type) == STATUS_FLASH_READ_FAIL);
        assert(!tag_emulation_place_revision(0,sense));
        unsigned before = writes;
        fail_at = before + 1;
        assert(dispatch_reload(1004,0,type) == STATUS_FLASH_READ_FAIL && !senses[sense]);
        fail_at = 0;
        assert(dispatch_reload(1004,0,type) == STATUS_SUCCESS && senses[sense]);
        assert(hf_buffer.buffer[300] == 0xcd && lf_buffer.buffer[0] == 0x85);
        assert(tag_emulation_save());
        reload_persistent_pair();
        assert(hf_buffer.buffer[300] == 0xcd && lf_buffer.buffer[0] == 0x85);
    }
}

static void type4_ats_tests(void) {
    tag_emulation_sense_end();
    tag_emulation_set_slot(0);
    slotConfig.slots[0].tag_hf = TAG_TYPE_HF14A_4;
    slotConfig.slots[0].tag_lf = TAG_TYPE_UNDEFINED;
    uint8_t data[9+255] = {4,1,2,3,4,0x44,0,0x20,254};
    memset(data+9,0x74,255);
    m_data_cmd_map[0].cmd = 6002;
    m_data_cmd_map[0].cmd_before = m_data_cmd_map[0].cmd_after = NULL;
    m_data_cmd_map[0].cmd_processor = cmd_processor_hf14a_4_set_anti_coll;
    on_data_frame_received(6002,0,sizeof(data)-1,data);
    assert(dispatch_status == STATUS_SUCCESS && identity_writes == 1);
    assert(type4_identity.ats.length == 254 && !memcmp(type4_identity.ats.data,data+9,254));
    nfc_tag_14a_coll_res_entity_t before = type4_identity;
    data[1] ^= 1;
    data[8] = 255;
    on_data_frame_received(6002,0,sizeof(data),data);
    assert(dispatch_status == STATUS_PAR_ERR && identity_writes == 1);
    assert(!memcmp(&before,&type4_identity,sizeof(before)));
    m_data_cmd_map[0].cmd_before = m_data_cmd_map[0].cmd_after = m_data_cmd_map[0].cmd_processor = probe_handler;
}

static void interrupted_clear_dispatch_tests(void) {
    for (unsigned side = TAG_SENSE_LF; side <= TAG_SENSE_HF; side++) {
        reset_factory_fixture();
        unsigned peer = side == TAG_SENSE_HF ? TAG_SENSE_LF : TAG_SENSE_HF;
        unsigned opposite = index_of(0x1100,peer);
        test_record_t image = records[opposite];
        uint8_t name[] = {3,'o','l','d'};
        assert(fds_write_sync(0x1200,peer,sizeof(name),name));

        // Reboot after the dump is gone, with the old active type still in flash.
        tag_emulation_sense_end();
        assert(fds_delete_sync(0x1100,side));
        memset(hf_words,0,sizeof(hf_words));
        memset(lf_words,0,sizeof(lf_words));
        assert(tag_emulation_load_config() && !tag_emulation_load_data());
        tag_emulation_sense_run();
        assert(load_failed[side] && !senses[side] && senses[peer]);
        uint8_t clear[] = {0,side,1}, stop[] = {1}, start[] = {0};
        unsigned before = writes;
        assert(dispatch_slot_cmd(1046,cmd_processor_slot_clear_checked,clear,3) == STATUS_DEVICE_MODE_ERROR);
        assert(dispatch_slot_cmd(1001,cmd_processor_change_device_mode,(uint8_t[]){1,0},2) == STATUS_FLASH_READ_FAIL);
        assert(dispatch_slot_cmd(1001,cmd_processor_change_device_mode,stop,1) == STATUS_SUCCESS);
        assert(mode == DEVICE_MODE_READER && !senses[side] && !senses[peer] && load_failed[side]);
        assert(dispatch_slot_cmd(1001,cmd_processor_change_device_mode,start,1) == STATUS_FLASH_READ_FAIL);
        dispatch_expect(DATA_CMD_HF14A_SCAN,false);
        assert(mode == DEVICE_MODE_READER && writes == before && !tag_emulation_images_ready());
        assert(dispatch_slot_cmd(1046,cmd_processor_slot_clear_checked,clear,3) == STATUS_SUCCESS);
        assert(tag_emulation_images_ready());
        reload_persistent_pair();
        assert(tag_emulation_side_empty(0,side) && is_slot_enabled(0,peer));
        assert(!memcmp(&records[opposite],&image,sizeof(image)));
        assert(fds_record_matches(0x1200,peer,sizeof(name),name));
    }
}

static void family_dispatch_tests(void) {
    reset_factory_fixture();
    for (unsigned occupied = 0; occupied <= 1; occupied++) {
        slotConfig.slots[0].tag_hf = occupied ? TAG_TYPE_SLIX : TAG_TYPE_UNDEFINED;
        assert(image_command_status(4018,0,NULL) == STATUS_SUCCESS);
        data_frame_tx_t *reply = cmd_processor_hf14a_get_anti_coll_data(4018,0,0,NULL);
        assert(reply->status == STATUS_SUCCESS && !reply->size);
        assert(image_command_status(4001,0,NULL) == STATUS_INVALID_SLOT_TYPE);
    }
    // Each rejected command must stop before the first map hook.
    tag_emulation_sense_end();
    tag_emulation_set_slot(0);
    unsigned before = writes;
    const tag_specific_type_t lf_types[] = {
        TAG_TYPE_EM410X, TAG_TYPE_HID_PROX, TAG_TYPE_VIKING, TAG_TYPE_PAC, TAG_TYPE_IOPROX,
        TAG_TYPE_JABLOTRON, TAG_TYPE_IDTECK, TAG_TYPE_PARADOX, TAG_TYPE_INDALA,
        TAG_TYPE_FARPOINTE_PYRAMID, TAG_TYPE_EM410X_ELECTRA, TAG_TYPE_UNDEFINED
    };
    for (unsigned i = 0; i < ARRAY_SIZE(lf_types); i++) {
        slotConfig.slots[0].tag_lf = lf_types[i];
        for (unsigned cmd = 5000; cmd <= 5019; cmd++) {
            unsigned family = (cmd - 5000) / 2;
            dispatch_expect(cmd, i == family || (i == 10 && family == 0));
        }
    }
    const tag_specific_type_t hf_types[] = {
        TAG_TYPE_UNDEFINED, TAG_TYPE_MIFARE_Mini, TAG_TYPE_MIFARE_1024, TAG_TYPE_MIFARE_4096,
        TAG_TYPE_NTAG_213, TAG_TYPE_MF0ICU1, TAG_TYPE_NTAG_212, TAG_TYPE_HF14A_4, TAG_TYPE_SEOS,
        TAG_TYPE_SLIX_L, TAG_TYPE_SLIX, TAG_TYPE_PICOPASS, TAG_TYPE_ST25TB512_AT, TAG_TYPE_DESFIRE
    };
    for (unsigned i = 0; i < ARRAY_SIZE(hf_types); i++) {
        tag_specific_type_t hf = hf_types[i];
        slotConfig.slots[0].tag_hf = hf;
        bool classic = i >= 1 && i <= 3, type2 = i >= 4 && i <= 6;
        bool type4 = hf == TAG_TYPE_HF14A_4, seos = hf == TAG_TYPE_SEOS;
        for (unsigned cmd = 4000; cmd <= 4044; cmd++) {
            if (cmd == 4002 || cmd == 4003) continue;
            bool allowed = cmd == 4018 ? true : cmd == 4001 ? classic || type2 || type4 || seos :
                cmd >= 4042 ? seos : cmd >= 4019 && cmd <= 4037 ? type2 : classic;
            dispatch_expect(cmd, allowed);
        }
        for (unsigned rw = 0; rw < 2; rw++) {
            dispatch_expect(4300 + rw,hf == TAG_TYPE_SLIX_L || hf == TAG_TYPE_SLIX);
            dispatch_expect(4310 + rw,hf == TAG_TYPE_ST25TB512_AT);
            dispatch_expect(4320 + rw,hf == TAG_TYPE_DESFIRE);
            dispatch_expect(4330 + rw,hf == TAG_TYPE_PICOPASS);
        }
        dispatch_expect(4332,hf == TAG_TYPE_PICOPASS);
        for (unsigned occupied = 0; occupied <= 1; occupied++) {
            slotConfig.slots[0].tag_lf = occupied ? TAG_TYPE_EM410X : TAG_TYPE_UNDEFINED;
            for (unsigned cmd = 6000; cmd <= 6005; cmd++) dispatch_expect(cmd,cmd >= 6004 || type4);
            dispatch_expect(6010,type4);
        }
    }
    slotConfig.slots[0].tag_hf = TAG_TYPE_HF14A_4;
    config_trusted = false;
    for (unsigned cmd = 6000; cmd <= 6005; cmd++) dispatch_expect(cmd,false);
    dispatch_expect(6010,false);
    config_trusted = true;
    assert(writes == before);
}

static void factory_content_tests(void) {
    for (unsigned slot = 0; slot <= 1; slot++) {
        for (unsigned sense = TAG_SENSE_LF; sense <= TAG_SENSE_HF; sense++) {
            for (unsigned fault = 0; fault < 3; fault++) {
                reset_factory_fixture();
                unsigned index = index_of(0x1100+slot,sense);
                test_record_t old = records[index];
                tag_slot_config_t original = slotConfig;
                tag_specific_type_t target = sense == TAG_SENSE_LF ? TAG_TYPE_JABLOTRON : TAG_TYPE_NTAG_213;
                assert(dispatch_reload(1004,slot,target) == STATUS_SUCCESS);
                // Acknowledge without writing, change one byte with geometry
                // intact, or leave an extra valid record after the update.
                if (fault == 0) retain_at = writes + 2;
                if (fault == 1) {
                    corrupt_at = writes + 2;
                    corrupt_offset = sense == TAG_SENSE_HF ? 300 : 2; // payload, valid header
                }
                if (fault == 2) duplicate_at = writes + 2;
                assert(dispatch_reload(1005,slot,target) == STATUS_FLASH_WRITE_FAIL);
                retain_at = corrupt_at = duplicate_at = corrupt_offset = 0;
                assert(!records[33].size && !duplicates[index].size);
                assert(fds_record_matches(0x1100+slot,sense,old.size,old.data));
                assert(!memcmp(&slotConfig,&original,sizeof(original)));
                reload_persistent_pair();
                assert(!memcmp(&slotConfig,&original,sizeof(original)));
                assert(fds_record_matches(0x1100+slot,sense,old.size,old.data));
            }
        }
    }
}

static void duplicate_recovery_tests(void) {
    for (unsigned order = 0; order < 4; order++) {
        reset_factory_fixture();
        const unsigned dump = index_of(0x1100,TAG_SENSE_LF);
        test_record_t old_dump = records[dump], old_config = records[0];
        assert(slot_factory_begin(0,TAG_SENSE_LF));
        seed(0,TAG_SENSE_LF,TAG_TYPE_JABLOTRON,0x39);
        assert(write_slot_config(&slotConfig));
        // Power cut after replacement finalization, before invalidation.
        duplicates[dump] = old_dump;
        duplicates[0] = old_config;
        if (order & 1) { duplicates[dump] = records[dump]; records[dump] = old_dump; }
        if (order & 2) { duplicates[0] = records[0]; records[0] = old_config; }
        assert(!fds_record_matches(0x1100,TAG_SENSE_LF,old_dump.size,old_dump.data));
        assert(!fds_record_matches(0x1000,1,old_config.size,old_config.data));
        tag_emulation_sense_end();
        memset(lf_words,0xde,sizeof(lf_words));
        delete_error = 0x1100;
        assert(!tag_emulation_load_config() && !tag_emulation_config_trusted());
        assert(!tag_emulation_save() && records[33].size);
        delete_error = 0;
        residual_dump = true;
        assert(!tag_emulation_save() && records[33].size);
        residual_dump = false;
        if (!(order & 1)) {
            // The rollback update itself leaves another valid generation.
            duplicate_at = writes + 1;
            assert(!tag_emulation_save() && records[33].size && duplicates[dump].size);
            duplicate_at = 0;
        }
        delete_error = FDS_FACTORY_UNDO_FILE_ID;
        assert(!tag_emulation_save() && records[33].size && !tag_emulation_config_trusted());
        delete_error = 0;
        tag_emulation_sense_run();
        assert(!senses[TAG_SENSE_LF]);
        assert(tag_emulation_save() && tag_emulation_config_trusted());
        assert(senses[TAG_SENSE_LF] && lf_buffer.buffer[0] == 0x46);
        assert(!records[33].size && !duplicates[dump].size && !duplicates[0].size);
        assert(fds_record_matches(0x1100,TAG_SENSE_LF,old_dump.size,old_dump.data));
        assert(fds_record_matches(0x1000,1,old_config.size,old_config.data));
        assert(slotConfig.slots[0].tag_lf == TAG_TYPE_EM410X);
        lf_buffer.buffer[0] = 0x76;
        hf_buffer.buffer[300] = 0xae;
        assert(tag_emulation_save());
        reload_persistent_pair();
        assert(lf_buffer.buffer[0] == 0x76 && hf_buffer.buffer[300] == 0xae);
    }
}

static void boot_cleanup_tests(void) {
    for (unsigned fault = 0; fault < 3; fault++) {
        reset_factory_fixture();
        assert(slot_factory_begin(0,TAG_SENSE_LF));
        seed(0,TAG_SENSE_LF,TAG_TYPE_JABLOTRON,0x36);
        assert(write_slot_config(&slotConfig));
        tag_emulation_sense_end();
        if (!fault) delete_error = FDS_FACTORY_UNDO_FILE_ID;
        if (fault == 1) fail_at = writes + 1;
        if (fault == 2) read_failure = FDS_FACTORY_UNDO_FILE_ID;
        assert(!tag_emulation_load_config() && !tag_emulation_config_trusted());
        assert(records[33].size && !tag_emulation_load_data());
        fail_at = delete_error = read_failure = 0;
        assert(tag_emulation_save() && !records[33].size && tag_emulation_images_ready());
        assert(slotConfig.slots[0].tag_lf == TAG_TYPE_EM410X && lf_buffer.buffer[0] == 0x46);
    }
}

// Drive the real transport parser so opens bind to its request generation.
#undef data_frame_make
#undef data_frame_tx_t
static unsigned open_calls;
static void open_transfer(uint16_t command,uint16_t status,uint16_t len,uint8_t *body) {
    uint16_t size;
    if (command == 1043)
        assert(slot_snapshot_request(body,len,output,sizeof(output),&size) == STATUS_SUCCESS);
    else
        assert(command == 1044 && slot_restore_request(body,len,output,&size) == STATUS_SUCCESS);
    open_calls++;
}
static void abandoned_transfer_tests(void) {
    on_data_frame_complete(open_transfer);
    for (unsigned source = 0; source < DATA_SOURCE_COUNT; source++) {
        for (unsigned cmd = 1043; cmd <= 1044; cmd++) {
            reset_factory_fixture();
            uint8_t begin[] = {1,1,TAG_SENSE_LF,0,14,0,0,0,0};
            revision_bytes(begin+5,1,TAG_SENSE_LF);
            data_frame_tx_t *frame = cmd == 1043 ?
                data_frame_make(cmd,0,2,begin+1) : data_frame_make(cmd,0,sizeof(begin),begin);
            unsigned before = open_calls;
            data_frame_receive_from(source,frame->buffer,frame->length);
            data_frame_process();
            assert(open_calls == before+1);
            data_frame_disconnect(1-source);
            slot_serial_poll();
            assert(!slot_factory_begin(0,TAG_SENSE_LF)); // other source cannot abandon it
            uint8_t token[5] = {3};
            memcpy(token+1,output,4);
            data_frame_disconnect(source);
            assert(dispatch_reload(1004,0,TAG_TYPE_JABLOTRON) == STATUS_SUCCESS);
            assert(dispatch_reload(1005,0,TAG_TYPE_JABLOTRON) == STATUS_SUCCESS);
            uint16_t size;
            assert(slot_snapshot_request(token+1,4,output,sizeof(output),&size) == STATUS_BUSY);
            assert(slot_restore_request(token,5,output,&size) == STATUS_BUSY);
            assert(slotConfig.slots[0].tag_lf == TAG_TYPE_JABLOTRON);
        }
    }
    reset_factory_fixture();
    assert(slot_factory_begin(0,TAG_SENSE_LF));
    seed(0,TAG_SENSE_LF,TAG_TYPE_JABLOTRON,0x36);
    fail_at = writes + 1;
    assert(!slot_factory_finish(false));
    data_frame_disconnect(DATA_SOURCE_USB);
    data_frame_disconnect(DATA_SOURCE_BLE);
    slot_serial_poll();
    assert(slot_clear_pending() && records[33].size);
    fail_at = 0;
    reload_persistent_pair();
    assert(lf_buffer.buffer[0] == 0x46);
}

int main(void) {
    /* Variable-size DESFire images use the existing v2 slot envelope. */
    uint8_t desfire[] = {7,4,1,2,3,4,5,6,0,10,0,0,'D','F','U','1',0x44,3,0x20,2,2,0,0,0};
    slot_image_shape_t df_shape;uint16_t df_size;
    assert(slot_image_encode(TAG_TYPE_DESFIRE,desfire,sizeof(desfire),encoded,sizeof(encoded),&df_size));
    assert(df_size==29);
    assert(slot_image_decode(encoded,df_size,(uint8_t *)decoded_words,sizeof(decoded_words),&df_shape));
    assert(df_shape.native_bytes==sizeof(desfire) && !memcmp(desfire,decoded_words,sizeof(desfire)));
    assert(!slot_image_decode(encoded,df_size-1,(uint8_t *)decoded_words,sizeof(decoded_words),&df_shape));
    encoded[0]=1;
    assert(!slot_image_decode(encoded,df_size,(uint8_t *)decoded_words,sizeof(decoded_words),&df_shape));
    roundtrips();
    /* NFC-V v2 envelopes carry unchanged legacy payloads, not NFC-A structs. */
    for (unsigned product=0;product<2;product++) {
        unsigned blocks=product?32:16, count=product?28:8;
        tag_specific_type_t type=product?TAG_TYPE_SLIX:TAG_TYPE_SLIX_L;
        uint8_t raw[192]={0xe0,4,product?1:3,product?0x10:0};
        for(unsigned i=12;i<32+blocks*4;i++)raw[i]=i*7;
        for(unsigned i=0;i<blocks;i++)raw[32+blocks*4+i]=i%2;
        uint16_t size;slot_image_shape_t shape;
        assert(slot_image_encode(type,raw,32+blocks*5,encoded,sizeof(encoded),&size));
        assert(size==37+blocks*5);
        assert(slot_image_decode(encoded,size,(uint8_t *)decoded_words,sizeof(decoded_words),&shape));
        assert(shape.native_bytes==32+blocks*5 && shape.memory_bytes==count*4);
        assert(!memcmp(raw,decoded_words,shape.native_bytes));
        assert(!slot_image_decode(encoded,size-1,(uint8_t *)decoded_words,sizeof(decoded_words),&shape));
        encoded[0]=1;
        assert(!slot_image_decode(encoded,size,(uint8_t *)decoded_words,sizeof(decoded_words),&shape));
    }
    /* Version 2 carries ST25TB's existing explicit image without NFC-A fields. */
    memset(image_words,0,sizeof(image_words));
    uint8_t *st25=(uint8_t *)image_words;
    st25[7]=0xd0;st25[6]=2;st25[5]=0x33;st25[76]=0x5a;
    for(unsigned i=8;i<76;i++)st25[i]=i;
    uint16_t st25_size;
    slot_image_shape_t st25_shape;
    assert(slot_image_encode(TAG_TYPE_ST25TB512_AT,st25,80,encoded,sizeof(encoded),&st25_size));
    assert(st25_size==82 && encoded[0]==2 && encoded[81]==0x5a);
    assert(slot_image_decode(encoded,st25_size,(uint8_t *)decoded_words,sizeof(decoded_words),&st25_shape));
    assert(st25_shape.native_bytes==80 && !memcmp(image_words,decoded_words,80));
    encoded[10]^=1;
    assert(!slot_image_decode(encoded,st25_size,(uint8_t *)decoded_words,sizeof(decoded_words),&st25_shape));
    encoded[10]^=1;
    assert(!slot_image_decode(encoded,st25_size-1,(uint8_t *)decoded_words,sizeof(decoded_words),&st25_shape));
    /* The real model owns live ST25 bytes, separate from the shared buffer. */
    slotConfig.active_slot=0;slotConfig.slots[0].tag_hf=TAG_TYPE_ST25TB512_AT;
    memcpy(hf_buffer.buffer,st25,80);
    assert(st25tb_load(st25));
    assert(!slot_sense_requested[TAG_SENSE_HF]);
    uint32_t initial_revision=tag_emulation_place_revision(0,TAG_SENSE_HF);
    st25[8]^=0x5a;
    assert(st25tb_load(st25));
    // Metadata must use the frozen image while the shortcut owns RF storage.
    web_link_active = true;
    slot_sense_requested[TAG_SENSE_HF] = true;
    unsigned before_shortcut_poll = hf_sense_changes;
    assert(tag_emulation_place_revision(0, TAG_SENSE_HF) == initial_revision);
    assert(hf_sense_changes == before_shortcut_poll && slot_sense_requested[TAG_SENSE_HF]);
    web_link_active = false;
    slot_sense_requested[TAG_SENSE_HF] = false;
    uint32_t changed_revision=tag_emulation_place_revision(0,TAG_SENSE_HF);
    assert(initial_revision!=changed_revision);
    assert(!slot_sense_requested[TAG_SENSE_HF]);
    uint16_t snapshot_size=sizeof(decoded_words);tag_specific_type_t snapshot_type;
    assert(tag_emulation_snapshot(0,TAG_SENSE_HF,(uint8_t *)decoded_words,&snapshot_size,&snapshot_type));
    assert(snapshot_type==TAG_TYPE_ST25TB512_AT && snapshot_size==sizeof(hf_words));
    assert(((uint8_t *)decoded_words)[8]==st25[8]);
    assert(hf_buffer.buffer[8]==st25[8]);
    seed(0,TAG_SENSE_HF,TAG_TYPE_MIFARE_1024,1);seed(0,TAG_SENSE_LF,TAG_TYPE_EM410X,2);
    seed(1,TAG_SENSE_HF,TAG_TYPE_MIFARE_Mini,3);seed(1,TAG_SENSE_LF,TAG_TYPE_VIKING,4);
    tag_emulation_load_data();tag_emulation_sense_run();
    /* Re-selecting the same small image after a larger slot must not hash
     * unused bytes left by the other card in the shared HF buffer. */
    assert(tag_emulation_select_checked(1,(uint8_t *)decoded_words,sizeof(decoded_words)));
    uint32_t mini_revision=tag_emulation_place_revision(1,TAG_SENSE_HF);
    uint32_t viking_revision=tag_emulation_place_revision(1,TAG_SENSE_LF);
    seed(0,TAG_SENSE_HF,TAG_TYPE_MIFARE_4096,1);
    seed(0,TAG_SENSE_LF,TAG_TYPE_IOPROX,2);
    assert(tag_emulation_select_checked(0,(uint8_t *)decoded_words,sizeof(decoded_words)));
    assert(tag_emulation_select_checked(1,(uint8_t *)decoded_words,sizeof(decoded_words)));
    assert(tag_emulation_place_revision(1,TAG_SENSE_HF)==mini_revision);
    assert(tag_emulation_place_revision(1,TAG_SENSE_LF)==viking_revision);
    seed(0,TAG_SENSE_HF,TAG_TYPE_MIFARE_1024,1);
    seed(0,TAG_SENSE_LF,TAG_TYPE_EM410X,2);
    assert(tag_emulation_select_checked(0,(uint8_t *)decoded_words,sizeof(decoded_words)));
    unsigned unchanged_hf=hf_sense_changes;
    tag_emulation_place_revision(0,TAG_SENSE_HF);
    assert(hf_sense_changes==unchanged_hf);
    unsigned before=writes;uint8_t place[]={1,TAG_SENSE_HF};
    assert(call("open",place,2).status==200 && tag_emulation_get_slot()==0 && writes==before);
    assert(call("read",(uint8_t[]){0,0,0,9},4).status==200 && output[0]==1);
    assert(call("read",(uint8_t[]){0xff,0xff,0,1},4).status==400);
    place[0]=0;assert(call("open",place,2).status==200 && writes==before && senses[1]&&senses[2]);
    uint8_t lf_saved[4];memcpy(lf_saved,records[index_of(0x1101,1)].data,4);
    for(unsigned failure=1;failure<=4;failure++) {
        fail_at=0;seed(1,TAG_SENSE_HF,TAG_TYPE_MIFARE_Mini,3);
        uint16_t size=make_upload();upload(size,1,TAG_SENSE_HF);before=writes;fail_at=writes+failure;
        assert(call("commit",(uint8_t[]){1,1,'x'},3).status==200 && output[1]==STATUS_FLASH_WRITE_FAIL);
        assert(!memcmp(lf_saved,records[index_of(0x1101,1)].data,4));
        assert(slotConfig.slots[1].tag_lf==TAG_TYPE_VIKING && slotConfig.slots[1].enabled_lf);
        if(failure>1)assert(slotConfig.slots[1].tag_hf==TAG_TYPE_UNDEFINED && !slotConfig.slots[1].enabled_hf);
        assert(call("read",(uint8_t[]){0,0,0,1},4).status==409);
    }
    fail_at=0;
    assert(call("begin",(uint8_t[]){1,TAG_SENSE_HF,0,14},4).status==409);
    seed(1,TAG_SENSE_HF,TAG_TYPE_MIFARE_Mini,3);
    uint16_t size=make_upload();upload(size,1,TAG_SENSE_HF);
    api_response_t committed=call("commit",(uint8_t[]){1,6,'E','n','t','r',0xc3,0xa9},8);
    if(committed.status!=200 || output[1]!=STATUS_SUCCESS)
        fprintf(stderr,"Commit status %u, operation status %u, writes %u, fail at %u, type %u\n",committed.status,output[1],writes,fail_at,slotConfig.slots[1].tag_hf);
    assert(committed.status==200 && output[1]==STATUS_SUCCESS);
    assert(slotConfig.slots[1].tag_hf==TAG_TYPE_MIFARE_4096 && slotConfig.slots[1].enabled_hf && tag_emulation_get_slot()==0);
    place[0]=1;assert(call("open",place,2).status==200);
    unsigned total=(output[0]<<8)|output[1];assert(total==size);
    for(unsigned offset=0;offset<total;offset+=512) {
        unsigned count=total-offset<512?total-offset:512;uint8_t read[]={offset>>8,offset,count>>8,count};
        assert(call("read",read,4).status==200 && !memcmp(output,encoded+offset,count));
    }
    before=writes;
    assert(call("nick",(uint8_t[]){1,TAG_SENSE_HF,0xc0,0x80},4).status==400 && writes==before);
    assert(call("nick",(uint8_t[]){1,TAG_SENSE_HF,'O','K'},4).status==200 && output[1]==STATUS_SUCCESS);
    assert(call("enable",(uint8_t[]){1,TAG_SENSE_HF,0},3).status==200 && !slotConfig.slots[1].enabled_hf);
    assert(call("activate",(uint8_t[]){1},1).status==200 && tag_emulation_get_slot()==1 && mode==DEVICE_MODE_TAG);
    assert(call("open",place,2).status==200);
    assert(call("clear",place,2).status==200 && output[1]==STATUS_SUCCESS);
    assert(call("read",(uint8_t[]){0,0,0,1},4).status==409);
    assert(slotConfig.slots[1].tag_hf==TAG_TYPE_UNDEFINED && slotConfig.slots[1].tag_lf==TAG_TYPE_VIKING);
    assert(!fds_is_exists(0x1101,2) && !fds_is_exists(0x1201,2) && fds_is_exists(0x1101,1));
    assert(!memcmp(lf_saved,records[index_of(0x1101,1)].data,4));
    before=writes;fail_at=writes+1;memset(lf_words,0x55,4);uint16_t previous_crc=lf_crc;
    assert(!tag_emulation_select_checked(0,(uint8_t *)image_words,sizeof(image_words)) && lf_crc==previous_crc && slotConfig.active_slot==1);
    fail_at=0;assert(tag_emulation_select_checked(0,(uint8_t *)image_words,sizeof(image_words)) && records[index_of(0x1101,1)].data[0]==0x55 && writes>before+1);
    // Missing, truncated and invalid images must not select or enable a place.
    seed(2,TAG_SENSE_HF,TAG_TYPE_MIFARE_1024,7);
    unsigned target=index_of(0x1102,2);uint16_t target_size=records[target].size;
    uint8_t prior_uid=((nfc_tag_mf1_information_t *)hf_words)->res_coll.uid[0];
    before=writes;records[target].size=0;
    assert(call("activate",(uint8_t[]){2},1).status==422 && writes==before && slotConfig.active_slot==0);
    slotConfig.slots[2].enabled_hf=false;
    assert(call("enable",(uint8_t[]){2,TAG_SENSE_HF,1},3).status==422 && !slotConfig.slots[2].enabled_hf);
    records[target].size=4;
    assert(call("activate",(uint8_t[]){2},1).status==422 && writes==before);
    records[target].size=target_size;
    assert(((nfc_tag_mf1_information_t *)hf_words)->res_coll.uid[0]==prior_uid && senses[1] && senses[2]);
    unsigned active_record=index_of(0x1100,2);uint16_t active_size=records[active_record].size;
    records[active_record].size=0;slotConfig.slots[0].enabled_hf=false;
    assert(call("enable",(uint8_t[]){0,TAG_SENSE_HF,1},3).status==422 && !slotConfig.slots[0].enabled_hf);
    records[active_record].size=active_size;slotConfig.slots[0].enabled_hf=true;
    // Exercise production loading, including a failure after the HF buffer changed.
    seed(2,TAG_SENSE_LF,TAG_TYPE_VIKING,9);
    records[index_of(0x1102,1)].size=0;
    memset(lf_words,0x66,8);lf_crc=123;hf_crc=456;
    uint8_t lf_before[sizeof(lf_words)];memcpy(lf_before,lf_words,sizeof(lf_words));
    assert(!tag_emulation_select_checked(2,(uint8_t *)image_words,sizeof(image_words)));
    assert(slotConfig.active_slot==0 && !memcmp(lf_before,lf_words,sizeof(lf_words)) && senses[1] && senses[2]);
    // A config write failure after both loads restores live shadow memory.
    seed(2,TAG_SENSE_LF,TAG_TYPE_VIKING,9);
    memset(lf_words,0x77,8);memcpy(lf_before,lf_words,sizeof(lf_words));
    // Source saves are now clean; fail the selection's config write.
    assert(save_data_by_tag_type(0,slotConfig.slots[0].tag_hf));
    assert(save_data_by_tag_type(0,slotConfig.slots[0].tag_lf));
    fail_at=writes+1;before=writes;
    assert(!tag_emulation_select_checked(2,(uint8_t *)image_words,sizeof(image_words)));
    assert(writes==before+1 && slotConfig.active_slot==0 && !memcmp(lf_before,lf_words,sizeof(lf_words)));
    assert(((nfc_tag_mf1_information_t *)hf_words)->res_coll.uid[0]==prior_uid && senses[1] && senses[2]);
    fail_at=0;
    // Shadow-mode bytes have no persistent copy: rollback must restore RAM and its dirty CRC.
    shadow_hf=true;((nfc_tag_mf1_information_t *)hf_words)->res_coll.uid[0]=0x88;
    uint16_t dirty_crc=hf_crc;fail_at=writes+1;
    assert(!tag_emulation_select_checked(2,(uint8_t *)image_words,sizeof(image_words)));
    assert(slotConfig.active_slot==0 && hf_crc==dirty_crc &&
        ((nfc_tag_mf1_information_t *)hf_words)->res_coll.uid[0]==0x88 && senses[1] && senses[2]);
    fail_at=0;shadow_hf=false;
    // Replacing the active HF place must not let its rollback backup overwrite the upload.
    size=make_upload();upload(size,0,TAG_SENSE_HF);
    assert(call("commit",(uint8_t[]){1,1,'x'},3).status==200 && output[1]==STATUS_SUCCESS);
    assert(slotConfig.slots[0].tag_hf==TAG_TYPE_MIFARE_4096 &&
        ((nfc_tag_mf1_information_t *)hf_words)->res_coll.uid[0]==0xab && senses[1] && senses[2]);
    // Stale controls and documents cannot mutate a newer image, even under a new lease.
    uint8_t stale_place[7]={2,TAG_SENSE_HF};revision_bytes(stale_place+2,2,TAG_SENSE_HF);stale_place[6]=1;
    uint8_t stale_activate[9]={2};revision_bytes(stale_activate+1,2,TAG_SENSE_HF);revision_bytes(stale_activate+5,2,TAG_SENSE_LF);
    uint8_t stale_begin[8]={2,TAG_SENSE_HF,0,9};memcpy(stale_begin+4,stale_place+2,4);
    records[target].data[target_size-1]^=1;before=writes;
    assert(raw_call("clear",stale_place,6).status==409);
    assert(raw_call("enable",stale_place,7).status==409);
    stale_place[6]='x';assert(raw_call("nick",stale_place,7).status==409);
    assert(raw_call("open",stale_place,6).status==409);
    assert(raw_call("activate",stale_activate,9).status==409);
    assert(raw_call("begin",stale_begin,8).status==409 && writes==before);
    // Recheck at commit as well as begin: legacy/native changes need no new handshake.
    size=make_upload();upload(size,1,TAG_SENSE_HF);records[index_of(0x1101,1)].data[0]^=1;
    // The other frequency may change independently without invalidating this target.
    assert(call("commit",(uint8_t[]){1,1,'x'},3).status==200 && output[1]==STATUS_SUCCESS);
    size=make_upload();upload(size,1,TAG_SENSE_HF);before=writes;
    records[index_of(0x1101,2)].data[20]^=1;
    assert(call("commit",(uint8_t[]){1,1,'x'},3).status==409 && writes==before);
    // A write on RF resume must pair the old snapshot with its old fingerprint.
    uint8_t guarded_open[6]={0,TAG_SENSE_HF};revision_bytes(guarded_open+2,0,TAG_SENSE_HF);
    rf_write_on_resume=true;
    assert(raw_call("open",guarded_open,6).status==200);
    uint32_t snapshot_revision=(uint32_t)output[2]<<24 | (uint32_t)output[3]<<16 | (uint32_t)output[4]<<8 | output[5];
    assert(snapshot_revision!=tag_emulation_place_revision(0,TAG_SENSE_HF));
    assert(!memcmp(guarded_open+2,output+2,4) && !rf_write_on_resume);
    // Active RAM changes also invalidate a document without waiting for a flash save.
    uint32_t live_revision=tag_emulation_place_revision(0,TAG_SENSE_HF);
    ((uint8_t *)hf_words)[300]^=1;
    assert(tag_emulation_place_revision(0,TAG_SENSE_HF)!=live_revision);
    uint8_t hf_before[32];memcpy(hf_before,hf_words,sizeof(hf_before));
    memset(image_words,0x55,sizeof(image_words));
    assert(slot_image_encode(TAG_TYPE_EM410X,(uint8_t *)image_words,sizeof(image_words),encoded,sizeof(encoded),&size));
    upload(size,0,TAG_SENSE_LF);
    assert(call("commit",(uint8_t[]){1,2,'L','F'},4).status==200 && output[1]==STATUS_SUCCESS);
    assert(slotConfig.slots[0].tag_lf==TAG_TYPE_EM410X && slotConfig.slots[0].tag_hf==TAG_TYPE_MIFARE_4096 &&
        !memcmp(hf_before,hf_words,sizeof(hf_before)) && ((uint8_t *)lf_words)[0]==0x55 && senses[1] && senses[2]);
    web_slots_reset();assert(call("read",(uint8_t[]){0,0,0,1},4).status==409);
    // Serial captures reuse the codec/storage, never select a slot or persist data.
    seed(0, TAG_SENSE_HF, TAG_TYPE_MIFARE_4096, 0x42);
    seed(1, TAG_SENSE_HF, TAG_TYPE_MF0UL11, 0x55);
    tag_emulation_load_data();
    tag_emulation_sense_run();
    before = writes;
    unsigned prior_loads = loads;
    uint16_t serial_size;
    uint8_t active[] = {0, TAG_SENSE_HF};
    uint8_t inactive[] = {1, TAG_SENSE_HF};
    g_is_tag_emulating = true;
    unchanged_hf = hf_sense_changes;
    assert(slot_snapshot_request(active, 2, output, sizeof(output), &serial_size) == STATUS_BUSY);
    snapshot_size = sizeof(decoded_words);
    assert(!tag_emulation_snapshot(0, TAG_SENSE_HF, (uint8_t *)decoded_words, &snapshot_size, &snapshot_type));
    assert(hf_sense_changes == unchanged_hf && critical_depth == 0 && senses[1] && senses[2]);
    g_is_tag_emulating = false;
    assert(slot_snapshot_request(active, 2, output, sizeof(output), &serial_size) == STATUS_SUCCESS);
    assert(serial_size == 6 && critical_depth == 0 && senses[1] && senses[2]);
    uint8_t token[4];
    memcpy(token, output, 4);
    size = (unsigned)output[4] << 8 | output[5];
    assert(size > 4096);
    assert(slot_image_encode(TAG_TYPE_MIFARE_4096, (uint8_t *)hf_words, sizeof(hf_words), encoded, sizeof(encoded), &df_size));
    assert(size == df_size);
    ((nfc_tag_mf1_information_t *)hf_words)->memory[0][0] ^= 0xff;
    for (unsigned offset = 0; offset < size;) {
        unsigned count = size - offset < sizeof(output) ? size - offset : sizeof(output);
        uint8_t request[8];
        memcpy(request, token, 4);
        request[4] = offset >> 8;
        request[5] = offset;
        request[6] = count >> 8;
        request[7] = count;
        assert(slot_snapshot_request(request, sizeof(request), output, sizeof(output), &serial_size) == STATUS_SUCCESS);
        assert(serial_size == count && !memcmp(output, encoded + offset, count));
        offset += count;
    }
    unchanged_hf = hf_sense_changes;
    assert(slot_snapshot_request(inactive, 2, output, sizeof(output), &serial_size) == STATUS_SUCCESS);
    assert(hf_sense_changes == unchanged_hf && writes == before && loads == prior_loads && tag_emulation_get_slot() == 0);
    uint8_t stale_read[8];
    memcpy(stale_read, token, 4);
    memcpy(stale_read + 4, (uint8_t[]){0, 0, 0, 1}, 4);
    assert(slot_snapshot_request(stale_read, 8, output, sizeof(output), &serial_size) == STATUS_BUSY);
    assert(slot_snapshot_request(token, 4, output, sizeof(output), &serial_size) == STATUS_BUSY);
    assert(slot_snapshot_request(inactive, 2, output, sizeof(output), &serial_size) == STATUS_SUCCESS);
    memcpy(token, output, 4);
    uint8_t invalid_read[8];
    memcpy(invalid_read, token, 4);
    memcpy(invalid_read + 4, (uint8_t[]){0xff, 0xff, 0, 1}, 4);
    assert(slot_snapshot_request(invalid_read, 8, output, sizeof(output), &serial_size) == STATUS_PAR_ERR);
    assert(slot_snapshot_request(token, 4, output, sizeof(output), &serial_size) == STATUS_SUCCESS && serial_size == 0);
    assert(slot_snapshot_request(token, 4, output, sizeof(output), &serial_size) == STATUS_BUSY);
    assert(slot_snapshot_request(active, 2, output, sizeof(output), &serial_size) == STATUS_SUCCESS);
    memcpy(stale_read, output, 4);
    web_slots_reset();
    assert(slot_snapshot_request(stale_read, 8, output, sizeof(output), &serial_size) == STATUS_BUSY);
    assert(writes == before && loads == prior_loads && senses[1] && senses[2] && mode == DEVICE_MODE_TAG);
    ats_boundaries();
    serial_restore_tests();
    failed_selection_tests();
    failed_delete_tests();
    reset_failure_tests();
    shadow_retry_tests();
    configuration_tests();
    nickname_revision_tests();
    shutdown_hold_tests();
    clear_retry_tests();
    quarantine_retry_tests();
    failed_second_clone_side();
    type2_flag_restore_test();
    sensing_reload_tests();
    factory_rollback_tests();
    staged_identity_tests();
    inactive_type2_factory_test();
    retry_dirty_reload_tests();
    type4_ats_tests();
    interrupted_clear_dispatch_tests();
    family_dispatch_tests();
    factory_content_tests();
    duplicate_recovery_tests();
    boot_cleanup_tests();
    first_boot_append_tests();
    factory_vacancy_tests();
    checked_clear_tests();
    abandoned_transfer_tests();
    journal_generation_tests();
    duplicate_delete_tests();
    puts("Slot codecs, serial/web snapshots, upload ordering, save failures and opposite-frequency preservation passed");
}
