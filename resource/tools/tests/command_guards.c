#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

typedef int data_frame_tx_t;
enum { STATUS_SUCCESS, STATUS_PAR_ERR, STATUS_INVALID_SLOT_TYPE, TAG_TYPE_SEOS,
       NFC_TAG_SEOS_DATA_MAX = 255, NFC_TAG_SEOS_OID_MAX = 32, NFC_TAG_SEOS_DATA_TAG_MAX = 2,
       NFC_TAG_SEOS_DIVERSIFIER_MAX = 16, NFC_TAG_MF0_NTAG_DATA_SIZE = 4 };
typedef struct {
    uint8_t data_len, data[255], oid_len, oid[32], data_tag_len, data_tag[2],
            diversifier_len, diversifier[16], hash_alg, encr_alg;
} nfc_tag_seos_information_t;
typedef struct { uint8_t memory[45][4]; } nfc_tag_mf0_ntag_information_t;
typedef struct { void *buffer; } tag_data_buffer_t;
typedef struct { int tag_hf; } tag_slot_specific_type_t;
static nfc_tag_seos_information_t image;
static nfc_tag_mf0_ntag_information_t pages;
static int result, mutations;
static tag_data_buffer_t buffer;
static tag_data_buffer_t *get_buffer_by_tag_type(int type) {
    buffer.buffer = type == TAG_TYPE_SEOS ? (void *)&image : (void *)&pages;
    return &buffer;
}
static int *data_frame_make(int cmd, int status, int length, void *data) {
    (void)cmd; (void)length; (void)data;
    result = status;
    return &result;
}
#define tag_emulation_get_slot() 0
#define tag_emulation_get_specific_types_by_slot(slot, types) ((types)->tag_hf = (slot))
#define nfc_tag_mf0_ntag_get_nr_pages_by_tag_type(type) 45
#define settings_set_ble_pairing_enable(x) (++mutations)
#define nfc_tag_mf1_set_gen1a_magic_mode(x) (++mutations)
#define nfc_tag_mf1_set_gen2_magic_mode(x) (++mutations)
#define nfc_tag_mf1_set_use_mf1_coll_res(x) (++mutations)
#pragma GCC diagnostic ignored "-Wunused-parameter"
/* PROCESSORS */

int main(void) {
    int *(*setters[])(uint16_t, uint16_t, uint16_t, uint8_t *) = {
        cmd_processor_set_ble_pairing_enable, cmd_processor_mf1_set_gen1a_mode,
        cmd_processor_mf1_set_gen2_mode, cmd_processor_mf1_set_block_anti_coll_mode
    };
    for (unsigned i = 0; i < 4; ++i) {
        uint8_t pair[] = {0, 2};
        assert(*setters[i](0, 0, 0, NULL) == STATUS_PAR_ERR);
        assert(*setters[i](0, 0, 2, pair) == STATUS_PAR_ERR);
        assert(*setters[i](0, 0, 1, pair + 1) == STATUS_PAR_ERR);
        assert(*setters[i](0, 0, 1, pair) == STATUS_SUCCESS);
    }
    assert(mutations == 4);
    uint8_t record[] = {1, 1, 1, 2, 1, 3, 1, 4, 5, 6};
    nfc_tag_seos_information_t before = image;
    for (unsigned i = 0; i < sizeof(record); ++i) {
        assert(*cmd_processor_seos_write_emu_data(0, 0, i, record) == STATUS_PAR_ERR);
        assert(!memcmp(&image, &before, sizeof(image)));
    }
    assert(*cmd_processor_seos_write_emu_data(0, 0, sizeof(record), record) == STATUS_SUCCESS);
    assert(image.encr_alg == 6 && image.diversifier[0] == 4);
    uint8_t range[] = {44, 1};
    assert(*cmd_processor_mf0_ntag_read_emu_page_data(0, 0, 2, range) == STATUS_SUCCESS);
    range[1] = 2;
    assert(*cmd_processor_mf0_ntag_read_emu_page_data(0, 0, 2, range) == STATUS_PAR_ERR);
    uint8_t tlv[255] = {0}, tag, length, *value;
    uint16_t pos = 253;
    tlv[254] = 0x81;
    assert(!seos_next_tlv(tlv, sizeof(tlv), &pos, &tag, &length, &value) && pos == 253);
    tlv[254] = 0;
    assert(seos_next_tlv(tlv, sizeof(tlv), &pos, &tag, &length, &value) && pos == 255);
}
