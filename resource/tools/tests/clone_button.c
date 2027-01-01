// Run the real button handlers with shared HF/LF buffers and synthetic scan results.
#include <assert.h>
#include <string.h>
#include "app_status.h"
#include "tag_emulation.h"
#include "tag_persistence.h"
#include "lf_tag_em.h"
#include "nfc_mf1.h"
#include "nfc_mf0_ntag.h"

#define NRF_LOG_INFO(...)
#define NRF_LOG_ERROR(...)
#define DEVICE_MODE_READER 1
#define bsp_delay_ms(ms) ((void)0)
#define pcd_14a_reader_antenna_on() ((void)0)
#define pcd_14a_reader_antenna_off() ((void)0)
#define scan_hidprox(data, count) STATUS_LF_TAG_NO_FOUND
#define scan_ioprox(data, count) STATUS_LF_TAG_NO_FOUND
#define scan_viking(data) STATUS_LF_TAG_NO_FOUND
#define scan_jablotron(data) STATUS_LF_TAG_NO_FOUND
#define light_up_by_slot() ((void)0)

#define HF_READER_OUTPUT_BYTES 408
#define DATA_CMD_PICOPASS_SCAN 2320
#define PICOPASS_IMAGE_SIZE 256
static uint16_t hf_reader_command(uint16_t command, uint16_t length, const uint8_t *data,
                                  uint8_t *output, size_t capacity, uint16_t *size) {
    assert(command == DATA_CMD_PICOPASS_SCAN && length == 0 && data == NULL);
    assert(output != NULL && capacity >= HF_READER_OUTPUT_BYTES);
    memset(output, 0, 33);
    output[0] = 0x01;
    memset(output + 1, 0xA5, 8);
    *size = 33;
    return STATUS_HF_TAG_OK;
}
static bool nfc_tag_15_default_image(tag_specific_type_t type, uint8_t *image, size_t capacity) {
    assert(type == TAG_TYPE_PICOPASS && capacity >= PICOPASS_IMAGE_SIZE);
    memset(image, 0xFF, PICOPASS_IMAGE_SIZE);
    return true;
}


static tag_slot_specific_type_t slots[TAG_MAX_SLOT_NUM];
static uint8_t active, mode, destination;
static enum { NONE, SOURCE, DESTINATION, NICKNAME, NICK_READ, DUMP_READ, FACTORY_READ } fail;
static unsigned factory_length;
static uint8_t stored[16];
static bool fds_write_sync(uint16_t id, uint16_t key, unsigned size, void *source) {
    uint8_t *bytes = source;
    if (factory_length) {
        assert(id == 3 && key == TAG_SENSE_LF && size == factory_length);
        unsigned rounded = (size + 3u) & ~3u;
        assert(rounded <= sizeof(stored));
        memcpy(stored, bytes, rounded); // model FDS reading the complete last word
        assert((uintptr_t)source % sizeof(uint32_t) == 0);
        for (unsigned i = size; i < rounded; i++) assert(stored[i] == 0);
        return true;
    }
    assert(id == active && key != 0 && size == 36 && bytes[0] == 6);
    return fail != NICKNAME;
}
static bool fds_create_sync(uint16_t id, uint16_t key, unsigned size, void *src, bool *created) {
    assert(!created);
    return fds_write_sync(id,key,size,src);
}
bool tag_emulation_store_factory(uint8_t slot, tag_sense_type_t sense, uint16_t length, void *bytes) {
    return fds_write_sync(slot,sense,length,bytes);
}
static unsigned orphan;
bool tag_emulation_side_empty(uint8_t slot, tag_sense_type_t sense) {
    return !(orphan & (1u << slot)) && !(sense == TAG_SENSE_LF ? slots[slot].tag_lf : slots[slot].tag_hf);
}
static bool fds_record_matches(uint16_t id, uint16_t key, unsigned size, uint8_t *bytes) {
    assert(id == active && key != 0 && size == 36 && bytes[0] == 6);
    return fail != NICK_READ;
}
static unsigned red, green, scans, factories, saves, selections;
static bool hf_ok, lf_ok, factory_ok = true;
static nfc_tag_mf1_information_t hf;
static uint8_t lf[16];
static tag_data_buffer_t hf_buffer = {.buffer = (uint8_t *)&hf}, lf_buffer = {.buffer = lf};
static void offline_status_error(void) { red++; }
static void offline_status_ok(void) { green++; }
static int get_device_mode(void) { return mode; }
static void reader_mode_enter(void) { mode = DEVICE_MODE_READER; }
static void tag_mode_enter(void) { mode = 0; }
uint8_t tag_emulation_get_slot(void) { return active; }
void tag_emulation_get_specific_types_by_slot(uint8_t slot, tag_slot_specific_type_t *types) {
    *types = slots[slot];
}
tag_data_buffer_t *get_buffer_by_tag_type(tag_specific_type_t type) {
    if (!type) return NULL;
    return type == TAG_TYPE_MIFARE_1024 ? &hf_buffer : &lf_buffer;
}
bool tag_emulation_factory_blank(uint8_t slot, tag_specific_type_t type) {
    assert(slot == destination && type);
    factories++;
    return factory_ok;
}
bool tag_emulation_change_slot(uint8_t slot, bool sense_disable) {
    assert(slot == destination && !sense_disable);
    assert(!slots[slot].tag_lf && !slots[slot].tag_hf);
    assert(lf[0] == 0x11 && hf.res_coll.uid[0] == 0x22);
    if (fail == SOURCE) return false;
    active = slot;
    selections++;
    return true;
}
static void publish_clone_type(uint8_t slot, tag_specific_type_t type) {
    assert(slot == active && slot == destination);
    if (type == TAG_TYPE_MIFARE_1024) slots[slot].tag_hf = type;
    else slots[slot].tag_lf = type;
}
bool tag_emulation_load_clone(uint8_t slot, tag_specific_type_t type) {
    if (fail == FACTORY_READ) return false;
    publish_clone_type(slot, type);
    return true;
}
bool tag_emulation_verify_clone(tag_sense_type_t sense) {
    assert(sense == TAG_SENSE_HF || sense == TAG_SENSE_LF);
    return fail != DUMP_READ;
}
void tag_emulation_slot_set_enable(uint8_t slot, tag_sense_type_t sense, bool enable) {
    assert(slot == active && enable && sense);
}
bool tag_emulation_load_by_buffer(tag_specific_type_t type, bool update) {
    assert(type == slots[active].tag_lf && !update);
    return true;
}
bool tag_emulation_save(void) { assert(active == destination); saves++; return fail != DESTINATION; }
void get_fds_map_by_slot_sense_type_for_nick(uint8_t slot, tag_sense_type_t sense, fds_slot_record_map_t *map) {
    map->id = slot;
    map->key = sense;
}
static uint8_t scan_em410x(uint8_t *data) {
    scans++;
    data[1] = TAG_TYPE_EM410X;
    data[2] = 0xaa;
    return lf_ok ? STATUS_LF_TAG_OK : STATUS_LF_TAG_NO_FOUND;
}
typedef struct { uint8_t uid_len, uid[4], atqa[2], sak, ats_len, ats[1]; } picc_14a_tag_t;
static uint8_t pcd_14a_reader_scan_auto(picc_14a_tag_t *tag) {
    scans++;
    *tag = (picc_14a_tag_t){.uid_len = 4, .uid = {0xbb}};
    return hf_ok ? STATUS_HF_TAG_OK : 1;
}

tag_sense_type_t get_sense_type_from_tag_type(tag_specific_type_t type) {
    assert(type != TAG_TYPE_UNDEFINED);
    return TAG_SENSE_LF;
}
void get_fds_map_by_slot_sense_type_for_dump(uint8_t slot, tag_sense_type_t sense, fds_slot_record_map_t *map) {
    map->id = slot;
    map->key = sense;
}
/* LF_FACTORIES */
static void test_lf_factory_bounds(void) {
    static const struct {
        tag_datas_factory_t factory;
        tag_specific_type_t type;
        unsigned length;
    } cases[] = {
        {lf_tag_em410x_data_factory, TAG_TYPE_EM410X, 5},
        {lf_tag_em410x_data_factory, TAG_TYPE_EM410X_ELECTRA, 13},
        {lf_tag_hidprox_data_factory, TAG_TYPE_HID_PROX, 13},
        {lf_tag_ioprox_data_factory, TAG_TYPE_IOPROX, 16},
        {lf_tag_viking_data_factory, TAG_TYPE_VIKING, 4},
        {lf_tag_pac_data_factory, TAG_TYPE_PAC, 8},
        {lf_tag_jablotron_data_factory, TAG_TYPE_JABLOTRON, 5},
        {lf_tag_idteck_data_factory, TAG_TYPE_IDTECK, 8},
        {lf_tag_paradox_data_factory, TAG_TYPE_PARADOX, 6},
        {lf_tag_pyramid_data_factory, TAG_TYPE_FARPOINTE_PYRAMID, 16},
        {lf_tag_indala_data_factory, TAG_TYPE_INDALA, 8},
    };
    for (unsigned i = 0; i < sizeof(cases)/sizeof(*cases); i++) {
        factory_length = cases[i].length;
        memset(stored, 0xff, sizeof(stored));
        assert(cases[i].factory(3, cases[i].type));
        assert(stored[0] != 0xff);
        if (cases[i].type == TAG_TYPE_EM410X)
            assert(!memcmp(stored, (uint8_t[]){0xde,0xad,0xbe,0xef,0x88,0,0,0}, 8));
    }
    factory_length = 0;
    assert(!lf_tag_data_factory(3, TAG_TYPE_EM410X, stored, 17));
}

static bool trusted = true;
bool tag_emulation_config_trusted(void) { return trusted; }
/* CLONE */

int main(void) {
    test_lf_factory_bounds();
    active = 7;
    for (unsigned i = 0; i < TAG_MAX_SLOT_NUM; i++) {
        if (i % 2) slots[i].tag_lf = TAG_TYPE_EM410X;
        else slots[i].tag_hf = TAG_TYPE_MIFARE_1024;
    }
    slots[active].tag_hf = TAG_TYPE_MIFARE_1024;
    slots[active].tag_lf = TAG_TYPE_EM410X_ELECTRA;
    lf[0] = 0x11;
    hf.res_coll.uid[0] = 0x22;
    btn_fn_copy_ic_uid();
    assert(red == 1 && !green && !scans && !factories && !saves && active == 7 && !mode);

    destination = 2;
    slots[2] = slots[4] = (tag_slot_specific_type_t){0};
    trusted = false;
    btn_fn_copy_ic_uid();
    assert(red == 2 && !scans && !factories && !saves && active == 7);
    trusted = true;
    btn_fn_copy_ic_uid();
    assert(scans == 2 && !factories && !selections && !saves && active == 7 && !mode);
    assert(slots[7].tag_lf == TAG_TYPE_EM410X_ELECTRA);

    lf_ok = hf_ok = true;
    factory_ok = false;
    btn_fn_copy_ic_uid();
    assert(!green && !selections && !saves && active == 7);
    factory_ok = true;
    btn_fn_copy_ic_uid();
    assert(active == 2 && selections == 1 && saves == 1 && green == 1 && !mode);
    assert(slots[2].tag_lf == TAG_TYPE_EM410X && slots[2].tag_hf == TAG_TYPE_MIFARE_1024);
    assert(lf[0] == 0xaa && hf.res_coll.uid[0] == 0xbb);
    assert(!slots[4].tag_lf && !slots[4].tag_hf && slots[7].tag_lf == TAG_TYPE_EM410X_ELECTRA);

    destination = 4;
    // Simulate loss of the configuration publication after the first clone.
    active = 7;
    orphan = 1u << 2;
    slots[2] = (tag_slot_specific_type_t){0};
    lf[0] = 0x11;
    hf.res_coll.uid[0] = 0x22;
    lf_ok = false;
    mode = DEVICE_MODE_READER;
    btn_fn_copy_ic_uid();
    assert(active == 4 && !slots[4].tag_lf && slots[4].tag_hf == TAG_TYPE_MIFARE_1024);
    assert(saves == 2 && selections == 2 && mode == DEVICE_MODE_READER);
    // Both gestures share this handler. No empty slots remain.
    unsigned prior_red = red, prior_scans = scans;
    btn_fn_copy_ic_uid();
    assert(red == prior_red + 1 && scans == prior_scans && active == 4);
    assert(saves == 2 && selections == 2 && green == 2);

    orphan = 0;
    for (fail = SOURCE; fail <= FACTORY_READ; fail++) {
        unsigned errors = red;
        active = 7;
        destination = 2;
        slots[2] = (tag_slot_specific_type_t){0};
        lf[0] = 0x11;
        hf.res_coll.uid[0] = 0x22;
        lf_ok = hf_ok = true;
        btn_fn_copy_ic_uid();
        assert(red == errors + 1 && green == 2);
        if (fail == SOURCE) assert(active == 7 && !slots[2].tag_lf && !slots[2].tag_hf);
    }
}
