#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

typedef int data_frame_tx_t;
enum { STATUS_SUCCESS, STATUS_PAR_ERR, STATUS_MEM_ERR };
typedef enum {
    TAG_TYPE_EM410X, TAG_TYPE_EM410X_ELECTRA, TAG_TYPE_HID_PROX, TAG_TYPE_IOPROX, TAG_TYPE_IDTECK,
    TAG_TYPE_VIKING, TAG_TYPE_PAC, TAG_TYPE_JABLOTRON, TAG_TYPE_PARADOX, TAG_TYPE_INDALA, TAG_TYPE_FARPOINTE_PYRAMID
} tag_specific_type_t;
typedef struct { tag_specific_type_t tag_lf; } tag_slot_specific_type_t;
typedef struct { uint16_t length; uint8_t *buffer; } tag_data_buffer_t;
static uint8_t image[20], replacement[20];
static tag_data_buffer_t buffer = {sizeof(image), image};
static tag_specific_type_t active;
static bool load_ok;
static unsigned loads;
static uint16_t expected_size;
#define tag_emulation_get_specific_types_by_slot(slot, types) ((types)->tag_lf = active)
static tag_data_buffer_t *get_buffer_by_tag_type(tag_specific_type_t type) {
    assert(type == active);
    return &buffer;
}
static bool tag_emulation_load_by_buffer(tag_specific_type_t type, bool update_crc) {
    assert(type == active && !update_crc && !memcmp(image, replacement, expected_size));
    ++loads;
    return load_ok;
}
static int *data_frame_make(int cmd, int status, int length, void *data) {
    static int result;
    assert(cmd == 1 && !length && !data);
    result = status;
    return &result;
}
#pragma GCC diagnostic ignored "-Wunused-parameter"
/* SETTERS */

int main(void) {
    const struct {
        int *(*set)(uint16_t, uint16_t, uint16_t, uint8_t *);
        tag_specific_type_t type;
        uint16_t size;
    } cases[] = {
        {cmd_processor_em410x_set_emu_id, TAG_TYPE_EM410X, LF_EM410X_TAG_ID_SIZE},
        {cmd_processor_em410x_set_emu_id, TAG_TYPE_EM410X_ELECTRA, LF_EM410X_ELECTRA_TAG_ID_SIZE},
        {cmd_processor_hidprox_set_emu_id, TAG_TYPE_HID_PROX, LF_HIDPROX_TAG_ID_SIZE},
        {cmd_processor_ioprox_set_emu_id, TAG_TYPE_IOPROX, LF_IOPROX_TAG_ID_SIZE},
        {cmd_processor_idteck_set_emu_id, TAG_TYPE_IDTECK, LF_IDTECK_TAG_ID_SIZE},
        {cmd_processor_viking_set_emu_id, TAG_TYPE_VIKING, LF_VIKING_TAG_ID_SIZE},
        {cmd_processor_pac_set_emu_id, TAG_TYPE_PAC, LF_PAC_TAG_ID_SIZE},
        {cmd_processor_jablotron_set_emu_id, TAG_TYPE_JABLOTRON, LF_JABLOTRON_TAG_ID_SIZE},
        {cmd_processor_paradox_set_emu_id, TAG_TYPE_PARADOX, LF_PARADOX_TAG_ID_SIZE},
        {cmd_processor_indala_set_emu_id, TAG_TYPE_INDALA, LF_INDALA_TAG_ID_SIZE},
        {cmd_processor_pyramid_set_emu_id, TAG_TYPE_FARPOINTE_PYRAMID, LF_PYRAMID_TAG_ID_SIZE},
    };
    uint8_t original[sizeof(image)];
    memset(original, 0x55, sizeof(original));
    memset(replacement, 0xAA, sizeof(replacement));
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        active = cases[i].type;
        expected_size = cases[i].size;
        memcpy(image, original, sizeof(image));
        loads = 0;
        load_ok = false;
        assert(*cases[i].set(1, 0, expected_size, replacement) == STATUS_MEM_ERR);
        assert(loads == 1 && !memcmp(image, original, sizeof(image)));
        load_ok = true;
        assert(*cases[i].set(1, 0, expected_size, replacement) == STATUS_SUCCESS);
        assert(loads == 2 && !memcmp(image, replacement, expected_size));
    }
}
