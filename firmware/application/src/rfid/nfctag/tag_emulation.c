#include "tag_emulation.h"
#include "slot_api.h"
#include "slot_image.h"
#include "app_util_platform.h"

#include "crc_utils.h"
#include "fds_ids.h"
#include "fds_util.h"
#include "lf_tag_em.h"
#include "nfc_14a.h"
#include "nfc_mf0_ntag.h"
#include "nfc_mf1.h"
#if !defined(NFC_MF1_FAST_SIM)
#include "mf1_emulator_crypto.h"
#endif
#include "nfc_14a_4.h"
#include "nfc_desfire.h"
#include "nfc_seos.h"
#include "nfc_st25tb.h"
#if defined(PROJECT_CHAMELEON_ULTRA)
#include "nfc_15.h"
#include "picopass/picopass.h"
#include "rf_workspace.h"
#endif
#include "st25tb/model.h"
#include "rfid_main.h"
#include "rgb_marquee.h"
#include "tag_persistence.h"
#include "app_timer.h"
#include "ble_main.h"
#include "syssleep.h"

#define NRF_LOG_MODULE_NAME tag_emu
#include "nrf_log.h"
#include "nrf_log_ctrl.h"
#include "nrf_log_default_backends.h"
NRF_LOG_MODULE_REGISTER();

/*
 * A card slot can simulate up to two cards at the same time, one ID 125kHz EM410X, and one IC 13.56MHz 14A.(May be able to support more in the future)
 * When starting, you should start the startup listener on demand (there is no emulated card when there is no data, but you need to monitor the state on demand)
 * If the retrieved card slot configuration has a specified type of card, then loading the specified type of data should be carried out, and the necessary parameters of initialization should be performed.
 * When the on-field entry is detected, in addition to the relevant LED, you also need to start the emulation card according to whether the current data is loaded.
 * In the emulation card, all operations should be carried out based on the data loaded in RAM. After the analog card is over, the modified data should be preserved to Flash
 *
 * ......
 */

// Is the logo in the analog card?
bool g_is_tag_emulating = false;
static bool slot_sense_held, slot_sense_requested[3];
// A failed boot/reload or rollback must never publish the old shared bytes.
// A failed legacy reload can retain a dirty, previously valid live image.
// Bind that copy again before saving it instead of re-reading stale flash.
static enum { LOAD_OK, LOAD_RETRY_FLASH, LOAD_RETRY_RAM } load_failed[3];
// Only the legacy 1005 handler consumes this intent. Never serialize it.
static tag_specific_type_t pending_type[TAG_MAX_SLOT_NUM][3];

APP_TIMER_DEF(m_web_link_timer);
static volatile bool web_link_active, web_link_expired;
typedef struct {
    nfc_tag_14a_coll_res_entity_t res_coll;
    nfc_tag_mf0_ntag_configure_t config;
    uint8_t memory[NTAG213_TOTAL_PAGES][NFC_TAG_MF0_NTAG_DATA_SIZE];
} web_link_image_t;
static const web_link_image_t web_link_template = {
    .res_coll = {
        .size = NFC_TAG_14A_UID_DOUBLE_SIZE,
        .atqa = {0x44, 0x00},
        .uid = {0x04, 0x68, 0x95, 0xFA, 0x5C, 0x64, 0x80},
    },
    .config = {.mode_block_write = NFC_TAG_MF0_NTAG_WRITE_DENIED},
    .memory = {
        [0] = {0x04, 0x68, 0x95, 0x71},
        [1] = {0xFA, 0x5C, 0x64, 0x80},
        [2] = {0x42, 0x48, 0x00, 0x00},
        [3] = {0xE1, 0x10, 0x12, 0x0F}, // 144 NDEF bytes, read-only
        [41] = {0x04, 0x00, 0x00, 0xFF}, // no password protection
        [43] = {0xFF, 0xFF, 0xFF, 0xFF},
        [NTAG213_PAGES + 1] = {0x00, 0x04, 0x04, 0x02},
        [NTAG213_PAGES + 2] = {0x01, 0x00, 0x0F, 0x03},
    },
};

static tag_specific_type_t tag_specific_type_old2new_lf_values[][2] = {TAG_SPECIFIC_TYPE_OLD2NEW_LF_VALUES};
static tag_specific_type_t tag_specific_type_old2new_hf_values[][2] = {TAG_SPECIFIC_TYPE_OLD2NEW_HF_VALUES};
static tag_specific_type_t tag_specific_type_lf_values[] = {TAG_SPECIFIC_TYPE_LF_VALUES};
static tag_specific_type_t tag_specific_type_hf_values[] = {TAG_SPECIFIC_TYPE_HF_VALUES};

bool is_tag_specific_type_valid(tag_specific_type_t tag_type) {
#if !defined(PROJECT_CHAMELEON_ULTRA)
    if (tag_type == TAG_TYPE_ST25TB512_AT || tag_type == TAG_TYPE_SLIX_L ||
            tag_type == TAG_TYPE_SLIX || tag_type == TAG_TYPE_PICOPASS) return false;
#endif
    bool valid = false;
    for (uint16_t i = 0; i < ARRAYLEN(tag_specific_type_lf_values); i++) {
        valid |= (tag_type == tag_specific_type_lf_values[i]);
    }
    for (uint16_t i = 0; i < ARRAYLEN(tag_specific_type_hf_values); i++) {
        valid |= (tag_type == tag_specific_type_hf_values[i]);
    }
    return valid;
}
// **********************  Specific parameters start **********************

/**
 * Tag data stored in flash. Total length must be aligned by 4 bytes (whole words).
 */
static uint8_t m_tag_data_buffer_lf[20];  // LF card data buffer
static uint16_t m_tag_data_lf_crc;
static tag_data_buffer_t m_tag_data_lf = {sizeof(m_tag_data_buffer_lf), m_tag_data_buffer_lf, &m_tag_data_lf_crc};

static uint8_t m_tag_data_buffer_hf[4500];  // HF card data buffer
static uint16_t m_tag_data_hf_crc;
static tag_data_buffer_t m_tag_data_hf = {sizeof(m_tag_data_buffer_hf), m_tag_data_buffer_hf, &m_tag_data_hf_crc};

/**
 * Eight card slots, each card slot has its own unique configuration
 */
static bool config_trusted;
static bool boot_recovery_pending;
static bool initializing_default;
static tag_slot_config_t slotConfig ALIGN_U32;
static const tag_slot_config_t factory_config = {
    // Configure activated card slot, default activation of the 0th card slot (the first card)
    .version = TAG_SLOT_CONFIG_CURRENT_VERSION,
    .active_slot = 0,
    // Configuration card slots
    // See tag_emulation_factory_init for actual tag content
    .slots = {
        { .enabled_hf = true,  .enabled_lf = true,  .tag_hf = TAG_TYPE_MIFARE_1024, .tag_lf = TAG_TYPE_EM410X,    },  // 1
        { .enabled_hf = true,  .enabled_lf = false, .tag_hf = TAG_TYPE_MF0ICU1,     .tag_lf = TAG_TYPE_UNDEFINED, },  // 2
        { .enabled_hf = false, .enabled_lf = true,  .tag_hf = TAG_TYPE_UNDEFINED,   .tag_lf = TAG_TYPE_EM410X,    },  // 3
        { .enabled_hf = false, .enabled_lf = false, .tag_hf = TAG_TYPE_UNDEFINED,   .tag_lf = TAG_TYPE_UNDEFINED, },  // 4
        { .enabled_hf = false, .enabled_lf = false, .tag_hf = TAG_TYPE_UNDEFINED,   .tag_lf = TAG_TYPE_UNDEFINED, },  // 5
        { .enabled_hf = false, .enabled_lf = false, .tag_hf = TAG_TYPE_UNDEFINED,   .tag_lf = TAG_TYPE_UNDEFINED, },  // 6
        { .enabled_hf = false, .enabled_lf = false, .tag_hf = TAG_TYPE_UNDEFINED,   .tag_lf = TAG_TYPE_UNDEFINED, },  // 7
        { .enabled_hf = false, .enabled_lf = false, .tag_hf = TAG_TYPE_UNDEFINED,   .tag_lf = TAG_TYPE_UNDEFINED, },  // 8
    },
};

// ********************** Specific parameter ends **********************

/**
 * The data of the tag is loaded to the RAM and the mapping table of the operation of the regulating notification,
 * The mapping structure is:
 * Field -type detailed tag type Loading data The notification of the notification of the notification of the notification of the call recovery data before saving the data of the realization data of the function card data
 */
static tag_base_handler_map_t tag_base_map[] = {
    {TAG_SENSE_HF, TAG_TYPE_DESFIRE, nfc_desfire_load, nfc_desfire_save, nfc_desfire_factory, &m_tag_data_hf},
    // LF tag emulation
    {TAG_SENSE_LF, TAG_TYPE_EM410X,      lf_tag_data_loadcb,           lf_tag_em410x_data_savecb,    lf_tag_em410x_data_factory,    &m_tag_data_lf},
    {TAG_SENSE_LF, TAG_TYPE_EM410X_ELECTRA, lf_tag_data_loadcb,        lf_tag_em410x_data_savecb,    lf_tag_em410x_data_factory,    &m_tag_data_lf},
    {TAG_SENSE_LF, TAG_TYPE_HID_PROX,    lf_tag_data_loadcb,           lf_tag_hidprox_data_savecb,   lf_tag_hidprox_data_factory,   &m_tag_data_lf},
    {TAG_SENSE_LF, TAG_TYPE_IOPROX,      lf_tag_data_loadcb,           lf_tag_ioprox_data_savecb,    lf_tag_ioprox_data_factory,    &m_tag_data_lf},
    {TAG_SENSE_LF, TAG_TYPE_VIKING,      lf_tag_data_loadcb,           lf_tag_viking_data_savecb,    lf_tag_viking_data_factory,    &m_tag_data_lf},
    {TAG_SENSE_LF, TAG_TYPE_PAC,         lf_tag_data_loadcb,           lf_tag_pac_data_savecb,       lf_tag_pac_data_factory,       &m_tag_data_lf},
    {TAG_SENSE_LF, TAG_TYPE_JABLOTRON,   lf_tag_data_loadcb,           lf_tag_jablotron_data_savecb, lf_tag_jablotron_data_factory, &m_tag_data_lf},
    {TAG_SENSE_LF, TAG_TYPE_IDTECK,      lf_tag_data_loadcb,           lf_tag_idteck_data_savecb,    lf_tag_idteck_data_factory,    &m_tag_data_lf},
    {TAG_SENSE_LF, TAG_TYPE_PARADOX,     lf_tag_data_loadcb,           lf_tag_paradox_data_savecb,   lf_tag_paradox_data_factory,   &m_tag_data_lf},
    {TAG_SENSE_LF, TAG_TYPE_FARPOINTE_PYRAMID, lf_tag_data_loadcb,     lf_tag_pyramid_data_savecb,   lf_tag_pyramid_data_factory,   &m_tag_data_lf},
    {TAG_SENSE_LF, TAG_TYPE_INDALA,      lf_tag_data_loadcb,           lf_tag_indala_data_savecb,    lf_tag_indala_data_factory,    &m_tag_data_lf},
    // MF1 tag emulation
    {TAG_SENSE_HF, TAG_TYPE_MIFARE_Mini, nfc_tag_mf1_data_loadcb,      nfc_tag_mf1_data_savecb,      nfc_tag_mf1_data_factory,      &m_tag_data_hf},
    {TAG_SENSE_HF, TAG_TYPE_MIFARE_1024, nfc_tag_mf1_data_loadcb,      nfc_tag_mf1_data_savecb,      nfc_tag_mf1_data_factory,      &m_tag_data_hf},
    {TAG_SENSE_HF, TAG_TYPE_MIFARE_2048, nfc_tag_mf1_data_loadcb,      nfc_tag_mf1_data_savecb,      nfc_tag_mf1_data_factory,      &m_tag_data_hf},
    {TAG_SENSE_HF, TAG_TYPE_MIFARE_4096, nfc_tag_mf1_data_loadcb,      nfc_tag_mf1_data_savecb,      nfc_tag_mf1_data_factory,      &m_tag_data_hf},
    // NTAG tag emulation
    {TAG_SENSE_HF, TAG_TYPE_NTAG_210,    nfc_tag_mf0_ntag_data_loadcb, nfc_tag_mf0_ntag_data_savecb, nfc_tag_mf0_ntag_data_factory, &m_tag_data_hf},
    {TAG_SENSE_HF, TAG_TYPE_NTAG_212,    nfc_tag_mf0_ntag_data_loadcb, nfc_tag_mf0_ntag_data_savecb, nfc_tag_mf0_ntag_data_factory, &m_tag_data_hf},
    {TAG_SENSE_HF, TAG_TYPE_NTAG_213,    nfc_tag_mf0_ntag_data_loadcb, nfc_tag_mf0_ntag_data_savecb, nfc_tag_mf0_ntag_data_factory, &m_tag_data_hf},
    {TAG_SENSE_HF, TAG_TYPE_NTAG_215,    nfc_tag_mf0_ntag_data_loadcb, nfc_tag_mf0_ntag_data_savecb, nfc_tag_mf0_ntag_data_factory, &m_tag_data_hf},
    {TAG_SENSE_HF, TAG_TYPE_NTAG_216,    nfc_tag_mf0_ntag_data_loadcb, nfc_tag_mf0_ntag_data_savecb, nfc_tag_mf0_ntag_data_factory, &m_tag_data_hf},
    // MF0 tag emulation
    {TAG_SENSE_HF, TAG_TYPE_MF0ICU1,     nfc_tag_mf0_ntag_data_loadcb, nfc_tag_mf0_ntag_data_savecb, nfc_tag_mf0_ntag_data_factory, &m_tag_data_hf},
    {TAG_SENSE_HF, TAG_TYPE_MF0ICU2,     nfc_tag_mf0_ntag_data_loadcb, nfc_tag_mf0_ntag_data_savecb, nfc_tag_mf0_ntag_data_factory, &m_tag_data_hf},
    {TAG_SENSE_HF, TAG_TYPE_MF0UL11,     nfc_tag_mf0_ntag_data_loadcb, nfc_tag_mf0_ntag_data_savecb, nfc_tag_mf0_ntag_data_factory, &m_tag_data_hf},
    {TAG_SENSE_HF, TAG_TYPE_MF0UL21,     nfc_tag_mf0_ntag_data_loadcb, nfc_tag_mf0_ntag_data_savecb, nfc_tag_mf0_ntag_data_factory, &m_tag_data_hf},
    // ISO14443-4 T=CL emulation
    {TAG_SENSE_HF, TAG_TYPE_HF14A_4,     nfc_tag_14a_4_data_loadcb,    nfc_tag_14a_4_data_savecb,    nfc_tag_14a_4_data_factory,    &m_tag_data_hf},
    {TAG_SENSE_HF, TAG_TYPE_SEOS,        nfc_tag_seos_data_loadcb,     nfc_tag_seos_data_savecb,     nfc_tag_seos_data_factory,     &m_tag_data_hf},
#if defined(PROJECT_CHAMELEON_ULTRA)
    {TAG_SENSE_HF, TAG_TYPE_SLIX_L, nfc_tag_15_load, nfc_tag_15_save, nfc_tag_15_factory, &m_tag_data_hf},
    {TAG_SENSE_HF, TAG_TYPE_SLIX, nfc_tag_15_load, nfc_tag_15_save, nfc_tag_15_factory, &m_tag_data_hf},
    {TAG_SENSE_HF, TAG_TYPE_PICOPASS, nfc_tag_15_load, nfc_tag_15_save, nfc_tag_15_factory, &m_tag_data_hf},
    {TAG_SENSE_HF, TAG_TYPE_ST25TB512_AT, nfc_st25tb_data_loadcb,    nfc_st25tb_data_savecb,      nfc_st25tb_data_factory,      &m_tag_data_hf},
#endif
};

static bool tag_emulation_load_config(void);
static bool tag_emulation_save_config(void);
static bool write_slot_config(const tag_slot_config_t *config);
static bool store_slot_config(const tag_slot_config_t *config);
static bool sync_snapshot_buffer(tag_specific_type_t type, tag_data_buffer_t *buffer);

/**
 * get the data loader for the specific type of tag
 */
static tag_datas_loadcb_t get_data_loadcb_from_tag_type(tag_specific_type_t type) {
    for (int i = 0; i < ARRAY_SIZE(tag_base_map); i++) {
        if (tag_base_map[i].tag_type == type) {
            return tag_base_map[i].data_on_load;
        }
    }
    return NULL;
}

bool tag_emulation_web_link_active(void) {
    return web_link_active;
}

static void web_link_timeout(void *context) {
    (void)context;
    web_link_expired = true;
}

static bool web_link_end(bool resume) {
    if (!web_link_active) return false;
    APP_ERROR_CHECK(app_timer_stop(m_web_link_timer));
    nfc_tag_14a_sense_switch(false);
    web_link_active = false;
    web_link_expired = false;
    g_is_tag_emulating = false;
    // Rebind the original RAM image, preserving unsaved and shadow writes.
    tag_specific_type_t type = slotConfig.slots[tag_emulation_get_slot()].tag_hf;
    tag_datas_loadcb_t loader = get_data_loadcb_from_tag_type(type);
    if (loader) loader(type, &m_tag_data_hf);
    if (resume && get_device_mode() == DEVICE_MODE_TAG) tag_emulation_sense_run();
    TAG_FIELD_LED_OFF();
    set_slot_light_color(get_color_by_slot(tag_emulation_get_slot()));
    light_up_by_slot();
    sleep_timer_start(SLEEP_DELAY_MS_BUTTON_CLICK);
    return true;
}

bool tag_emulation_web_link_stop(void) {
    return web_link_end(true);
}

void tag_emulation_web_link_start(void) {
    if (g_is_ble_connected || slot_sense_held || web_link_active || !tag_emulation_images_ready()) return;
    tag_mode_enter();
    tag_emulation_sense_end();
    if (!sync_snapshot_buffer(slotConfig.slots[tag_emulation_get_slot()].tag_hf, &m_tag_data_hf)) {
        tag_emulation_sense_run();
        return;
    }
#if defined(PROJECT_CHAMELEON_ULTRA)
    // Reader/sniffer operations have stopped; reuse their existing scratch RAM.
    web_link_image_t *image = rf_hf_sniff_workspace();
    STATIC_ASSERT(sizeof(*image) <= RF_HF_SNIFF_BYTES);
#else
    static web_link_image_t storage;
    web_link_image_t *image = &storage;
#endif
    memcpy(image, &web_link_template, sizeof(*image));
    static const char uri[] = "seclabz.github.io/ChameleonUnleashed/app/";
    const uint8_t header[] = {0x03, sizeof(uri) + 4, 0xD1, 0x01, sizeof(uri), 0x55, 0x04};
    uint8_t *ndef = image->memory[4];
    memcpy(ndef, header, sizeof(header));
    memcpy(ndef + sizeof(header), uri, sizeof(uri) - 1);
    ndef[sizeof(header) + sizeof(uri) - 1] = 0xFE;
    tag_data_buffer_t buffer = {sizeof(*image), (uint8_t *)image, NULL};
    nfc_tag_mf0_ntag_data_loadcb(TAG_TYPE_NTAG_213, &buffer);
    web_link_expired = false;
    web_link_active = true;
    g_is_tag_emulating = false;
    extern bool g_usb_led_marquee_enable;
    g_usb_led_marquee_enable = false;
    rgb_marquee_stop();
    set_slot_light_color(RGB_BLUE);
    uint32_t *leds = hw_get_led_array();
    for (unsigned i = 0; i < RGB_LIST_NUM; i++) nrf_gpio_pin_set(leds[i]);
    sleep_timer_stop();
    APP_ERROR_CHECK(app_timer_start(m_web_link_timer, APP_TIMER_TICKS(30000), NULL));
    nfc_tag_14a_sense_switch(true);
}

void tag_emulation_web_link_poll(void) {
    if (web_link_active && (web_link_expired || g_is_ble_connected))
        tag_emulation_web_link_stop();
}

/**
 * accordingToTheSpecifiedDetailedLabelType,ObtainTheOperationFunctionBeforeTheDataPreservationOfTheData
 */
static tag_datas_savecb_t get_data_savecb_from_tag_type(tag_specific_type_t type) {
    for (int i = 0; i < ARRAY_SIZE(tag_base_map); i++) {
        if (tag_base_map[i].tag_type == type) {
            return tag_base_map[i].data_on_save;
        }
    }
    return NULL;
}

/**
 * get factory data for specific tag type
 */
static tag_datas_factory_t get_data_factory_from_tag_type(tag_specific_type_t type) {
    for (int i = 0; i < ARRAY_SIZE(tag_base_map); i++) {
        if (tag_base_map[i].tag_type == type) {
            return tag_base_map[i].data_factory;
        }
    }
    return NULL;
}

/**
 * accordingToTheSpecifiedDetailedLabelType,ObtainItsBasicFieldInductionType
 */
tag_sense_type_t get_sense_type_from_tag_type(tag_specific_type_t type) {
    for (int i = 0; i < ARRAY_SIZE(tag_base_map); i++) {
        if (tag_base_map[i].tag_type == type) {
            return tag_base_map[i].sense_type;
        }
    }
    return TAG_SENSE_NO;
}

/**
 * Get buffer data according to tag type.
 */
tag_data_buffer_t *get_buffer_by_tag_type(tag_specific_type_t type) {
    if (type == TAG_TYPE_UNDEFINED) {
        return NULL;
    }
    for (int i = 0; i < ARRAY_SIZE(tag_base_map); i++) {
        if (tag_base_map[i].tag_type == type) {
            return tag_base_map[i].data_buffer;
        }
    }
    NRF_LOG_ERROR("no buffer valid for tag type %d.", type);
    return NULL;
}

/**
 * Load data from memory to the emulated card data.
 */
bool tag_emulation_load_by_buffer(tag_specific_type_t tag_type, bool update_crc) {
    if (!tag_emulation_config_trusted()) return false;
#if defined(PROJECT_CHAMELEON_ULTRA)
    if (tag_type == TAG_TYPE_SLIX_L || tag_type == TAG_TYPE_SLIX || tag_type == TAG_TYPE_PICOPASS) nfc_tag_15_prepare_load();
#endif
    // data has been read to buffer,
    // here we load buffer to the emulator to config pwm seq for the activated card slot.
    tag_datas_loadcb_t loader = get_data_loadcb_from_tag_type(tag_type);
    if (loader == NULL) {
        NRF_LOG_INFO("no data loader exists for the tag type.");
        return false;
    }

    tag_data_buffer_t *buffer = get_buffer_by_tag_type(tag_type);
    if (buffer == NULL) {
        return false;
    }

    int length = loader(tag_type, buffer);
    if (length <= 0 || length > buffer->length) return false;
    // Revisions include the live buffer. A smaller image must not retain
    // another slot's bytes beyond its native data, including in shadow mode.
    memset(buffer->buffer + length, 0, buffer->length - length);
    if (update_crc) {
        // afterReadingIsCompleted,WeCanSaveACrcOfTheCurrentDataWhenItIsStoredLater,ItCanBeUsedAsAReferenceForChangesComparison
        calc_14a_crc_lut(buffer->buffer, length, (uint8_t *)buffer->crc);
    }
    return true;
}

/**
 * Load card data based on tag type.
 */
static bool load_data_by_tag_type(uint8_t slot, tag_specific_type_t tag_type) {
    if (!tag_emulation_config_trusted()) return false;
    if (tag_type == TAG_TYPE_UNDEFINED) return true;
#if defined(PROJECT_CHAMELEON_ULTRA)
    if (tag_type == TAG_TYPE_ST25TB512_AT) st25tb_unload();
    if (tag_type == TAG_TYPE_SLIX_L || tag_type == TAG_TYPE_SLIX || tag_type == TAG_TYPE_PICOPASS) nfc_tag_15_prepare_load();
#endif
    tag_data_buffer_t *buffer = get_buffer_by_tag_type(tag_type);
    tag_datas_loadcb_t loader = get_data_loadcb_from_tag_type(tag_type);
    if (!buffer || !loader) return false;
    fds_slot_record_map_t map;
    get_fds_map_by_slot_sense_type_for_dump(slot, get_sense_type_from_tag_type(tag_type), &map);
    tag_data_buffer_t image = *buffer;
    if (!fds_read_sync(map.id, map.key, &image.length, image.buffer) ||
            !slot_record_valid(tag_type, image.buffer, image.length)) return false;
    if (tag_type == TAG_TYPE_ST25TB512_AT && image.length != 80) return false;
#if defined(PROJECT_CHAMELEON_ULTRA)
    if (tag_type == TAG_TYPE_SLIX_L && image.length != NFCV_IMAGE_SIZE(NFCV_SLIX_L_BLOCKS)) return false;
    if (tag_type == TAG_TYPE_SLIX && image.length != NFCV_IMAGE_SIZE(NFCV_SLIX_BLOCKS)) return false;
    if (tag_type == TAG_TYPE_PICOPASS && image.length != PICOPASS_IMAGE_SIZE) return false;
#endif
    // The callback must see the record length, not the larger shared buffer.
    int length = loader(tag_type, &image);
    if (length <= 0 || length > image.length) return false;
    memset(image.buffer + length, 0, buffer->length - length);
    calc_14a_crc_lut(image.buffer, length, (uint8_t *)image.crc);
    return true;
}

// Load a freshly initialized side before publishing its type. A failed
// factory read must never expose the previous slot's shared RAM contents.
bool tag_emulation_load_clone(uint8_t slot, tag_specific_type_t type) {
    if (!tag_emulation_config_trusted()) return false;
    if (slot != tag_emulation_get_slot()) return false;
    tag_sense_type_t sense = get_sense_type_from_tag_type(type);
    if (sense == TAG_SENSE_NO ||
            (sense == TAG_SENSE_HF ? slotConfig.slots[slot].tag_hf : slotConfig.slots[slot].tag_lf) != TAG_TYPE_UNDEFINED ||
            !load_data_by_tag_type(slot, type)) return false;
    if (sense == TAG_SENSE_HF) slotConfig.slots[slot].tag_hf = type;
    else slotConfig.slots[slot].tag_lf = type;
    load_failed[sense] = false;
    tag_emulation_slot_set_enable(slot, sense, true);
    return true;
}

bool tag_emulation_verify_clone(tag_sense_type_t sense) {
    uint8_t slot = tag_emulation_get_slot();
    tag_specific_type_t type = sense == TAG_SENSE_HF ? slotConfig.slots[slot].tag_hf : slotConfig.slots[slot].tag_lf;
    tag_data_buffer_t *buffer = get_buffer_by_tag_type(type);
    tag_datas_savecb_t save = get_data_savecb_from_tag_type(type);
    if (!buffer || !save) return false;
    int length = save(type, buffer);
    fds_slot_record_map_t map;
    get_fds_map_by_slot_sense_type_for_dump(slot, sense, &map);
    return length > 0 && length <= buffer->length && fds_record_matches(map.id, map.key, length, buffer->buffer);
}

// A pending request is stored as SHADOW. Roll it back if persistence fails.
static bool transition_shadow_request(tag_datas_savecb_t save, tag_data_buffer_t *buffer, bool rollback) {
    if (save == nfc_tag_mf1_data_savecb) {
        nfc_tag_mf1_information_t *image = (void *)buffer->buffer;
        if (!rollback && image->config.mode_block_write != NFC_TAG_MF1_WRITE_SHADOW_REQ) return false;
        image->config.mode_block_write = rollback ? NFC_TAG_MF1_WRITE_SHADOW_REQ : NFC_TAG_MF1_WRITE_SHADOW;
    } else if (save == nfc_tag_mf0_ntag_data_savecb) {
        nfc_tag_mf0_ntag_information_t *image = (void *)buffer->buffer;
        if (!rollback && image->config.mode_block_write != NFC_TAG_MF0_NTAG_WRITE_SHADOW_REQ) return false;
        image->config.mode_block_write = rollback ? NFC_TAG_MF0_NTAG_WRITE_SHADOW_REQ : NFC_TAG_MF0_NTAG_WRITE_SHADOW;
    } else {
        return false;
    }
    return true;
}

/**
 * Save data according to the type
 */
static bool save_data_by_tag_type(uint8_t slot, tag_specific_type_t tag_type) {
    // Maybe the card slot is not enabled to use the emulation of this type of label, and skip it directly to save this data
    if (tag_type == TAG_TYPE_UNDEFINED) {
        return true;
    }

    tag_data_buffer_t *buffer = get_buffer_by_tag_type(tag_type);
    if (buffer == NULL) {
        return false;
    }

    // The length of the data to be saved by the user should not exceed the size of the global buffer
    int data_byte_length = 0;
    tag_datas_savecb_t fn_savecb = get_data_savecb_from_tag_type(tag_type);
    if (fn_savecb == NULL) {  // Make sure that there is a real estate process
        NRF_LOG_INFO("Tag data saver no impl.");
        return false;
    }

    data_byte_length = fn_savecb(tag_type, buffer);
    // Make sure to save data, we can judge whether the data has changed through CRC
    if (data_byte_length < 0) return false;
    if (data_byte_length == 0) {
        NRF_LOG_INFO("Tag type %d data no save.", tag_type);
        return true;
    }
    // Make sure that the data to be stored is not greater than the size of the current buffer area
    if (data_byte_length > buffer->length) {
        NRF_LOG_ERROR("Tag data save length overflow.", tag_type);
        return false;
    }
    // A pending request must reach flash even if its final CRC matches.
    bool pending = transition_shadow_request(fn_savecb, buffer, false);
    uint16_t crc;
    calc_14a_crc_lut(buffer->buffer, data_byte_length, (uint8_t *)&crc);
    tag_sense_type_t sense_type = get_sense_type_from_tag_type(tag_type);
    // Get the special card slot FDS record information
    fds_slot_record_map_t map_info;
    get_fds_map_by_slot_sense_type_for_dump(slot, sense_type, &map_info);
    // A rollback may have restored the original CRC after its record was deleted.
    if (!pending && crc == *buffer->crc &&
            fds_record_matches(map_info.id, map_info.key, data_byte_length, buffer->buffer)) return true;
    bool ret = fds_write_sync(map_info.id, map_info.key, data_byte_length, buffer->buffer) &&
               fds_record_matches(map_info.id, map_info.key, data_byte_length, buffer->buffer);
    if (ret) {
        NRF_LOG_INFO("Save tag slot data success.");
    } else {
        if (pending) transition_shadow_request(fn_savecb, buffer, true);
        NRF_LOG_ERROR("Save tag slot data error.");
    }
    // After the preservation is completed, the CRC of the BUFFER in the corresponding memory
    if (ret) *buffer->crc = crc;
    return ret;
}

bool tag_emulation_load_data(void) {
    if (!tag_emulation_config_trusted()) return false;
    uint8_t slot = tag_emulation_get_slot();
    load_failed[TAG_SENSE_HF] = !load_data_by_tag_type(slot, slotConfig.slots[slot].tag_hf);
    load_failed[TAG_SENSE_LF] = !load_data_by_tag_type(slot, slotConfig.slots[slot].tag_lf);
    return !load_failed[TAG_SENSE_HF] && !load_failed[TAG_SENSE_LF];
}

bool tag_emulation_images_ready(void) {
    uint8_t slot = tag_emulation_get_slot();
    return tag_emulation_config_trusted() && !load_failed[TAG_SENSE_HF] && !load_failed[TAG_SENSE_LF] &&
           !pending_type[slot][TAG_SENSE_HF] && !pending_type[slot][TAG_SENSE_LF];
}

// Only a quarantined side can be reloaded here. Its peer may have live
// changes, including shadow data that must never be replaced from flash.
static bool save_active_side(uint8_t slot, tag_sense_type_t sense, tag_specific_type_t type) {
    if (!load_failed[sense]) return save_data_by_tag_type(slot, type);
    if (!tag_emulation_config_trusted()) return false;
    if (load_failed[sense] == LOAD_RETRY_RAM) {
        tag_data_buffer_t *buffer = get_buffer_by_tag_type(type);
        size_t capacity;
        uint8_t *scratch = slot_switch_scratch(&capacity);
        if (!buffer || buffer->length > capacity) return false;
        memcpy(scratch, buffer->buffer, buffer->length);
        bool rebound = tag_emulation_load_by_buffer(type, false);
        if (!rebound) memcpy(buffer->buffer, scratch, buffer->length);
        memset(scratch, 0, buffer->length);
        if (!rebound || !save_data_by_tag_type(slot, type)) return false;
    } else if (!load_data_by_tag_type(slot, type)) return false;
    load_failed[sense] = LOAD_OK;
    if (slot_sense_requested[sense] && !slot_sense_held && get_device_mode() == DEVICE_MODE_TAG)
        tag_emulation_sense_switch(sense, true);
    return true;
}

static bool tag_emulation_save_data(void) {
    // This is the recovery entry point. Resolve any failed clear before
    // allowing a reload, but still save the unaffected live side on error.
    if (!config_trusted) return false;
    tag_emulation_web_link_stop();
    uint8_t slot = tag_emulation_get_slot();
    uint8_t blocked = slot_retry_clear(slot);
    // An interrupted 1004/1005 sequence is never a successful save. The
    // committed type and any prior quarantine stay authoritative.
    bool interrupted = false;
    for (unsigned i = 0; i < TAG_MAX_SLOT_NUM; i++) {
        for (unsigned side = TAG_SENSE_LF; side <= TAG_SENSE_HF; side++) {
            if (!pending_type[i][side]) continue;
            pending_type[i][side] = TAG_TYPE_UNDEFINED;
            interrupted = true;
            if (slot == i && !load_failed[side] && slot_sense_requested[side] &&
                !slot_sense_held && get_device_mode() == DEVICE_MODE_TAG)
                tag_emulation_sense_switch(side, true);
        }
    }
    bool hf = blocked != TAG_SENSE_HF && save_active_side(slot, TAG_SENSE_HF, slotConfig.slots[slot].tag_hf);
    bool lf = blocked != TAG_SENSE_LF && save_active_side(slot, TAG_SENSE_LF, slotConfig.slots[slot].tag_lf);
    return !interrupted && hf && lf && !slot_clear_pending();
}

/**
 * @brief Get the type of labeling of the emulation card from the corresponding card slot.
 *
 * @param slot Card slot
 * @param tag_type Label
 */
void tag_emulation_get_specific_types_by_slot(uint8_t slot, tag_slot_specific_type_t *tag_types) {
    tag_types->tag_hf = slotConfig.slots[slot].tag_hf;
    tag_types->tag_lf = slotConfig.slots[slot].tag_lf;
}

/**
 * Delete the data specified by a card slot, if it is the current activated card slot data, we also need to dynamically close the emulation of this card
 */
bool tag_emulation_delete_data(uint8_t slot, tag_sense_type_t sense) {
    if (!tag_emulation_config_trusted()) return false;
    if (slot >= TAG_MAX_SLOT_NUM || (sense != TAG_SENSE_HF && sense != TAG_SENSE_LF)) return false;
    fds_slot_record_map_t map;
    get_fds_map_by_slot_sense_type_for_dump(slot, sense, &map);
    if (!fds_delete_sync(map.id, map.key) || fds_is_exists(map.id, map.key)) return false;
    pending_type[slot][sense] = TAG_TYPE_UNDEFINED;
    if (slot == tag_emulation_get_slot()) {
        tag_emulation_sense_switch(sense, false);
        load_failed[sense] = false;
    }
    if (sense == TAG_SENSE_HF) {
        slotConfig.slots[slot].tag_hf = TAG_TYPE_UNDEFINED;
        slotConfig.slots[slot].enabled_hf = false;
    } else {
        slotConfig.slots[slot].tag_lf = TAG_TYPE_UNDEFINED;
        slotConfig.slots[slot].enabled_lf = false;
    }
    return true;
}

// Pause the committed family, retaining its sensing request across retries.
static bool pause_slot_side(tag_sense_type_t sense) {
    bool requested = slot_sense_requested[sense];
    bool busy;
    CRITICAL_REGION_ENTER();
    busy = g_is_tag_emulating;
    if (!busy) {
        tag_emulation_sense_switch(sense, false);
        slot_sense_requested[sense] = requested;
    }
    CRITICAL_REGION_EXIT();
    return !busy;
}

bool tag_emulation_factory_matches(uint8_t slot, tag_specific_type_t type) {
    if (!tag_emulation_config_trusted() || slot >= TAG_MAX_SLOT_NUM) return false;
    tag_sense_type_t sense = get_sense_type_from_tag_type(type);
    if (sense == TAG_SENSE_NO) return false;
    if (!(sense == TAG_SENSE_HF ? slotConfig.slots[slot].tag_hf : slotConfig.slots[slot].tag_lf) &&
            !tag_emulation_side_empty(slot, sense)) return false;
    if (pending_type[slot][sense]) return pending_type[slot][sense] == type;
    return (sense == TAG_SENSE_HF ? slotConfig.slots[slot].tag_hf : slotConfig.slots[slot].tag_lf) == type;
}

// Configuration alone cannot establish vacancy after an interrupted write.
static bool side_records_absent(uint8_t slot, tag_sense_type_t sense) {
    fds_slot_record_map_t dump, nick;
    get_fds_map_by_slot_sense_type_for_dump(slot, sense, &dump);
    get_fds_map_by_slot_sense_type_for_nick(slot, sense, &nick);
    return !fds_is_exists(dump.id, dump.key) && !fds_is_exists(nick.id, nick.key);
}

bool tag_emulation_side_empty(uint8_t slot, tag_sense_type_t sense) {
    if (!tag_emulation_config_trusted() || slot >= TAG_MAX_SLOT_NUM ||
            (sense != TAG_SENSE_HF && sense != TAG_SENSE_LF)) return false;
    tag_specific_type_t type = sense == TAG_SENSE_HF ?
        slotConfig.slots[slot].tag_hf : slotConfig.slots[slot].tag_lf;
    return !type && side_records_absent(slot, sense);
}

uint8_t tag_emulation_first_empty_slot(void) {
    for (uint8_t i = 0; i < TAG_MAX_SLOT_NUM; i++)
        if (tag_emulation_side_empty(i, TAG_SENSE_HF) && tag_emulation_side_empty(i, TAG_SENSE_LF))
            return i;
    return TAG_MAX_SLOT_NUM;
}

// During initialization only a byte-for-byte factory image can be resumed.
// The same factories use create-only writes for a new side and permit updates
// only for an already configured side being explicitly initialized by 1005.
bool tag_emulation_store_factory(uint8_t slot, tag_sense_type_t sense, uint16_t length, void *bytes) {
    if (slot >= TAG_MAX_SLOT_NUM || (sense != TAG_SENSE_HF && sense != TAG_SENSE_LF)) return false;
    if (!initializing_default) return slot_factory_store(slot, sense, length, bytes);
    // The default factories provide word-padded, deterministic images.
    fds_slot_record_map_t map;
    get_fds_map_by_slot_sense_type_for_dump(slot, sense, &map);
    length = (length + 3u) & ~3u;
    if (fds_is_exists(map.id, map.key)) return fds_record_matches(map.id, map.key, length, bytes);
    return fds_create_sync(map.id, map.key, length, bytes, NULL);
}

// A hardware append has its own publish step and must never consume a
// serial client's staged type or overwrite an occupied side.
bool tag_emulation_factory_blank(uint8_t slot, tag_specific_type_t type) {
    if (!tag_emulation_config_trusted() || slot >= TAG_MAX_SLOT_NUM) return false;
    tag_sense_type_t sense = get_sense_type_from_tag_type(type);
    if (!tag_emulation_side_empty(slot, sense) || pending_type[slot][sense]) return false;
    tag_datas_factory_t factory = get_data_factory_from_tag_type(type);
    return factory && factory(slot, type);
}

static bool initialize_side(uint8_t slot, tag_sense_type_t sense, tag_specific_type_t type,
                            tag_datas_factory_t factory, uint8_t *scratch, size_t capacity) {
    if (!slot_factory_begin(slot, sense)) return false;
    bool valid = factory(slot, type);
    if (valid && slot == tag_emulation_get_slot()) {
        valid = load_data_by_tag_type(slot, type);
    } else if (valid) {
        fds_slot_record_map_t map;
        get_fds_map_by_slot_sense_type_for_dump(slot, sense, &map);
        uint16_t length = capacity;
        valid = fds_read_sync(map.id, map.key, &length, scratch) && length &&
                slot_record_valid(type, scratch, length);
    }
    tag_slot_config_t candidate = slotConfig;
    if (sense == TAG_SENSE_HF) candidate.slots[slot].tag_hf = type;
    else candidate.slots[slot].tag_lf = type;
    if (!valid || !write_slot_config(&candidate) || !slot_factory_finish(true)) {
        // A failed rollback remains guarded until save or boot recovers it.
        slot_factory_finish(false);
        return false;
    }
    slotConfig = candidate;
    return true;
}

// Keep the live image (including unsaved and shadow bytes) independent of
// the persistent undo record. A failed loader may have modified both.
static bool reload_active_side(uint8_t slot, tag_sense_type_t sense, tag_specific_type_t type,
                               tag_datas_factory_t factory) {
    tag_specific_type_t previous = sense == TAG_SENSE_HF ?
        slotConfig.slots[slot].tag_hf : slotConfig.slots[slot].tag_lf;
    tag_data_buffer_t *buffer = get_buffer_by_tag_type(type);
    size_t capacity;
    uint8_t *scratch = slot_switch_scratch(&capacity);
    if (!buffer || buffer->length > capacity || !pause_slot_side(sense)) return false;
    pending_type[slot][sense] = TAG_TYPE_UNDEFINED;
    if (!factory && load_failed[sense])
        return save_active_side(slot, sense, previous);
    bool live = previous && load_failed[sense] != LOAD_RETRY_FLASH;
    if (live && !load_failed[sense] && !sync_snapshot_buffer(previous, buffer)) {
        load_failed[sense] = LOAD_RETRY_RAM;
        return false;
    }
    memcpy(scratch, buffer->buffer, buffer->length);
    uint16_t crc = *buffer->crc;
    bool loaded = factory ? initialize_side(slot, sense, type, factory, scratch, capacity) :
                            load_data_by_tag_type(slot, type);
    if (!loaded) {
        memcpy(buffer->buffer, scratch, buffer->length);
        *buffer->crc = crc;
        load_failed[sense] = live ? LOAD_RETRY_RAM : LOAD_RETRY_FLASH;
        if (!previous) load_failed[sense] = LOAD_OK;
    } else {
        load_failed[sense] = LOAD_OK;
        if (slot_sense_requested[sense] && get_device_mode() == DEVICE_MODE_TAG)
            tag_emulation_sense_switch(sense, true);
    }
    memset(scratch, 0, capacity);
    return loaded;
}

bool tag_emulation_factory_data(uint8_t slot, tag_specific_type_t type) {
    if (!tag_emulation_factory_matches(slot, type)) return false;
    slot_serial_poll();
    tag_datas_factory_t factory = get_data_factory_from_tag_type(type);
    if (!factory) return false;
    tag_sense_type_t sense = get_sense_type_from_tag_type(type);
    if (slot == tag_emulation_get_slot()) return reload_active_side(slot, sense, type, factory);
    size_t capacity;
    uint8_t *scratch = slot_switch_scratch(&capacity);
    pending_type[slot][sense] = TAG_TYPE_UNDEFINED;
    bool saved = initialize_side(slot, sense, type, factory, scratch, capacity);
    memset(scratch, 0, capacity);
    return saved;
}

/**
 * Switch field induction monitoring status
 * @param enable: Whether to make the field induction
 */
static void tag_emulation_sense_switch_all(bool enable) {
    tag_emulation_sense_switch(TAG_SENSE_HF, enable);
    tag_emulation_sense_switch(TAG_SENSE_LF, enable);
}

/**
 * Switch field induction monitoring status
 * @param type: Field sensor type
 * @param enable: Whether to enable this type of field induction
 */
void tag_emulation_sense_switch(tag_sense_type_t type, bool enable) {
    if (type == TAG_SENSE_HF || type == TAG_SENSE_LF) slot_sense_requested[type] = enable;
    if (!config_trusted || slot_sense_held || ((type == TAG_SENSE_HF || type == TAG_SENSE_LF) &&
            (load_failed[type] || pending_type[tag_emulation_get_slot()][type]))) enable = false;
    uint8_t slot = tag_emulation_get_slot();
    // Check the parameters, not allowed to switch non -normal field
    switch (type) {
        case TAG_SENSE_NO:
            APP_ERROR_CHECK(NRF_ERROR_INVALID_PARAM);
            break;
        case TAG_SENSE_HF:
#if defined(PROJECT_CHAMELEON_ULTRA)
            if (slotConfig.slots[slot].tag_hf == TAG_TYPE_SLIX_L ||
                    slotConfig.slots[slot].tag_hf == TAG_TYPE_SLIX ||
                    slotConfig.slots[slot].tag_hf == TAG_TYPE_PICOPASS) {
                nfc_tag_14a_sense_switch(false);
                nfc_st25tb_sense_switch(false);
                nfc_tag_15_sense_switch(enable && slotConfig.slots[slot].enabled_hf);
                break;
            }
            nfc_tag_15_sense_switch(false);
            if (slotConfig.slots[slot].tag_hf == TAG_TYPE_ST25TB512_AT) {
                nfc_tag_14a_sense_switch(false);
                nfc_st25tb_sense_switch(enable && slotConfig.slots[slot].enabled_hf && st25tb_loaded());
                break;
            }
            nfc_st25tb_sense_switch(false);
#endif
            if (enable && (slotConfig.slots[slot].enabled_hf) &&
                    (slotConfig.slots[slot].tag_hf != TAG_TYPE_UNDEFINED)) {
#if !defined(NFC_MF1_FAST_SIM)
                if (slotConfig.slots[slot].tag_hf >= TAG_TYPE_MIFARE_Mini &&
                        slotConfig.slots[slot].tag_hf <= TAG_TYPE_MIFARE_4096) {
                    mf1_emulator_crypto_prepare();
                }
#endif
                nfc_tag_14a_sense_switch(true);
            } else {
                nfc_tag_14a_sense_switch(false);
            }
            break;
        case TAG_SENSE_LF:
            if (enable && (slotConfig.slots[slot].enabled_lf) &&
                    (slotConfig.slots[slot].tag_lf != TAG_TYPE_UNDEFINED)) {
                lf_tag_125khz_sense_switch(true);
            } else {
                lf_tag_125khz_sense_switch(false);
            }
            break;
    }
}

static void tag_emulation_migrate_slot_config_v0_to_v8(void) {
    // Copy old slotConfig content
    uint8_t tmpbuf[sizeof(slotConfig)];
    memcpy(tmpbuf, (uint8_t *)&slotConfig, sizeof(tmpbuf));
    NRF_LOG_INFO("Migrating slotConfig v0...");
    NRF_LOG_HEXDUMP_INFO(tmpbuf, sizeof(tmpbuf));
    // Populate new slotConfig struct
    slotConfig.version = TAG_SLOT_CONFIG_CURRENT_VERSION;
    slotConfig.active_slot = tmpbuf[0];
    for (uint8_t i = 0; i < ARRAYLEN(slotConfig.slots); i++) {
        bool enabled = tmpbuf[4 + (i * 4)] & 1;

        slotConfig.slots[i].tag_hf = tmpbuf[4 + (i * 4) + 2];
        for (uint8_t j = 0; j < ARRAYLEN(tag_specific_type_old2new_hf_values); j++) {
            if (slotConfig.slots[i].tag_hf == tag_specific_type_old2new_hf_values[j][0]) {
                slotConfig.slots[i].tag_hf = tag_specific_type_old2new_hf_values[j][1];
            }
        }
        slotConfig.slots[i].enabled_hf = slotConfig.slots[i].tag_hf != TAG_TYPE_UNDEFINED ? enabled : false;
        NRF_LOG_INFO("Slot %i HF: %02X->%04X enabled:%i", i, tmpbuf[4 + (i * 4) + 2], slotConfig.slots[i].tag_hf, slotConfig.slots[i].enabled_hf);

        slotConfig.slots[i].tag_lf = tmpbuf[4 + (i * 4) + 3];
        for (uint8_t j = 0; j < ARRAYLEN(tag_specific_type_old2new_lf_values); j++) {
            if (slotConfig.slots[i].tag_lf == tag_specific_type_old2new_lf_values[j][0]) {
                slotConfig.slots[i].tag_lf = tag_specific_type_old2new_lf_values[j][1];
            }
        }
        slotConfig.slots[i].enabled_lf = slotConfig.slots[i].tag_lf != TAG_TYPE_UNDEFINED ? enabled : false;
        NRF_LOG_INFO("Slot %i LF: %02X->%04X enabled:%i", i, tmpbuf[4 + (i * 4) + 3], slotConfig.slots[i].tag_lf, slotConfig.slots[i].enabled_lf);
    }
}

bool tag_emulation_config_trusted(void) {
    return config_trusted && !slot_clear_pending();
}

// The temporary baseline marks the entire initialization, including a cut
// before the normal configuration exists. Never infer first boot from missing
// dumps on a provisioned device, or import unclassified records as defaults.
static bool tag_emulation_factory_init(bool resuming, bool configured) {
    _Alignas(4) tag_slot_config_t baseline = factory_config;
    bool gap = false;
    for (unsigned i = 0; i < TAG_MAX_SLOT_NUM; i++) {
        for (unsigned sense = TAG_SENSE_LF; sense <= TAG_SENSE_HF; sense++) {
            tag_specific_type_t type = sense == TAG_SENSE_HF ?
                baseline.slots[i].tag_hf : baseline.slots[i].tag_lf;
            if (!configured || !type) {
                if (!side_records_absent(i, sense)) return false;
                continue;
            }
            // Only a prefix of the ordered default writes can already exist.
            fds_slot_record_map_t map;
            get_fds_map_by_slot_sense_type_for_nick(i, sense, &map);
            if (fds_is_exists(map.id, map.key)) return false;
            get_fds_map_by_slot_sense_type_for_dump(i, sense, &map);
            if (!fds_is_exists(map.id, map.key)) gap = true;
            else if (gap) return false;
        }
    }
    if (!resuming && !fds_create_sync(FDS_EMULATION_CONFIG_FILE_ID, FDS_EMULATION_INIT_RECORD_KEY,
                                      sizeof(baseline), &baseline, NULL)) return false;
    if (!configured && !fds_create_sync(FDS_EMULATION_CONFIG_FILE_ID, FDS_EMULATION_CONFIG_RECORD_KEY,
                                        sizeof(baseline), &baseline, NULL)) return false;
    // Both baseline records have been verified before the first factory call.
    for (unsigned i = 0; i < TAG_MAX_SLOT_NUM; i++) {
        for (unsigned sense = TAG_SENSE_LF; sense <= TAG_SENSE_HF; sense++) {
            tag_specific_type_t type = sense == TAG_SENSE_HF ?
                baseline.slots[i].tag_hf : baseline.slots[i].tag_lf;
            if (!type) continue;
            tag_datas_factory_t factory = get_data_factory_from_tag_type(type);
            if (!factory) return false;
            initializing_default = true;
            bool verified = factory(i, type);
            initializing_default = false;
            if (!verified) return false;
        }
    }
    if (!fds_delete_sync(FDS_EMULATION_CONFIG_FILE_ID, FDS_EMULATION_INIT_RECORD_KEY)) return false;
    slotConfig = baseline;
    return true;
}

// Read into a temporary object. In particular a failing close may already
// have copied every byte, including an out-of-range active slot.
static bool tag_emulation_load_config(void) {
    tag_slot_config_t candidate = {0};
    uint16_t length = sizeof(candidate);
    config_trusted = false;
    memset(&slotConfig, 0, sizeof(slotConfig));
    memset(pending_type, 0, sizeof(pending_type));
    if (!slot_factory_recover()) {
        boot_recovery_pending = true;
        return false;
    }
    uint32_t status = fds_read_result(FDS_EMULATION_CONFIG_FILE_ID, FDS_EMULATION_CONFIG_RECORD_KEY,
                                      &length, (uint8_t *)&candidate);
    if (status != NRF_SUCCESS && status != FDS_ERR_NOT_FOUND) return false;
    bool resuming = fds_is_exists(FDS_EMULATION_CONFIG_FILE_ID, FDS_EMULATION_INIT_RECORD_KEY);
    if (resuming && !fds_record_matches(FDS_EMULATION_CONFIG_FILE_ID, FDS_EMULATION_INIT_RECORD_KEY,
                                       sizeof(factory_config), (const uint8_t *)&factory_config)) return false;
    if (status == FDS_ERR_NOT_FOUND || resuming) {
        bool configured = status == NRF_SUCCESS;
        if (configured && (length != sizeof(candidate) || memcmp(&candidate, &factory_config, length))) return false;
        config_trusted = tag_emulation_factory_init(resuming, configured);
        if (config_trusted) boot_recovery_pending = false;
        return config_trusted;
    }
    bool legacy = candidate.version < TAG_SLOT_CONFIG_CURRENT_VERSION;
    if (candidate.version > TAG_SLOT_CONFIG_CURRENT_VERSION ||
            length != (legacy ? 4 + 4 * TAG_MAX_SLOT_NUM : sizeof(candidate))) return false;
    if (legacy) {
        slotConfig = candidate;
        tag_emulation_migrate_slot_config_v0_to_v8();
        candidate = slotConfig;
        memset(&slotConfig, 0, sizeof(slotConfig));
    }
    if (candidate.active_slot >= TAG_MAX_SLOT_NUM) return false;
    for (unsigned i = 0; i < TAG_MAX_SLOT_NUM; i++) {
        tag_specific_type_t hf = candidate.slots[i].tag_hf, lf = candidate.slots[i].tag_lf;
        if ((hf && get_sense_type_from_tag_type(hf) != TAG_SENSE_HF) ||
            (lf && get_sense_type_from_tag_type(lf) != TAG_SENSE_LF)) return false;
    }
    slotConfig = candidate;
    config_trusted = true;
    if (legacy && !tag_emulation_save_config()) config_trusted = false;
    if (config_trusted) boot_recovery_pending = false;
    return config_trusted;
}

static bool tag_emulation_save_config(void) {
    if (!config_trusted) return false;
    tag_slot_config_t stored;
    uint16_t length = sizeof(stored);
    uint32_t status = fds_read_result(FDS_EMULATION_CONFIG_FILE_ID, FDS_EMULATION_CONFIG_RECORD_KEY,
                                      &length, (uint8_t *)&stored);
    if (status != NRF_SUCCESS && status != FDS_ERR_NOT_FOUND) return false;
    return (status == NRF_SUCCESS && length == sizeof(stored) && !memcmp(&stored, &slotConfig, length)) ||
           store_slot_config(&slotConfig);
}

/**
 * Start tag emulation
 */
void tag_emulation_sense_run(void) {
    tag_emulation_sense_switch_all(true);
}

/**
 * Stop the tag emulation. Note that this function will absolutely block NFC-related events, including awakening MCU
 * If you still need to be awakened by NFC after the MCU is required, please do not call this function
 */
void tag_emulation_sense_end(void) {
    web_link_end(false);
    TAG_FIELD_LED_OFF();
    tag_emulation_sense_switch_all(false);
}

/* Autonomous emulators without nrf_crypto. Generic Type 4 can need a live host;
 * SEOS needs crypto. Ultralight C still misses reads during fast cold startup.
 * Audit callbacks and RF behavior before extending this list. */
bool tag_emulation_rf_only_safe(void) {
    if (fds_is_exists(FDS_FACTORY_UNDO_FILE_ID, FDS_FACTORY_UNDO_RECORD_KEY) ||
        fds_is_exists(FDS_EMULATION_CONFIG_FILE_ID, FDS_EMULATION_INIT_RECORD_KEY)) return false;
    tag_slot_config_t config;
    uint16_t length = sizeof(config);
    if (!fds_read_sync(FDS_EMULATION_CONFIG_FILE_ID, FDS_EMULATION_CONFIG_RECORD_KEY,
                       &length, (uint8_t *)&config) || length != sizeof(config) ||
        config.version != TAG_SLOT_CONFIG_CURRENT_VERSION || config.active_slot >= TAG_MAX_SLOT_NUM) return false;
    uint8_t slot = config.active_slot;
    tag_specific_type_t hf = config.slots[slot].tag_hf;
    tag_specific_type_t lf = config.slots[slot].tag_lf;
    bool supported = (hf >= TAG_TYPE_MIFARE_Mini && hf <= TAG_TYPE_MIFARE_4096) ||
        (hf >= TAG_TYPE_NTAG_213 && hf <= TAG_TYPE_NTAG_212 && hf != TAG_TYPE_MF0ICU2) ||
        hf == TAG_TYPE_DESFIRE ||
        hf == TAG_TYPE_SLIX_L || hf == TAG_TYPE_SLIX || hf == TAG_TYPE_PICOPASS || hf == TAG_TYPE_ST25TB512_AT;
    return config.slots[slot].enabled_hf && supported &&
        (lf == TAG_TYPE_EM410X || lf == TAG_TYPE_UNDEFINED);
}

/** Initialize the selected tag configuration and data. */
void tag_emulation_init(void) {
    APP_ERROR_CHECK(app_timer_create(&m_web_link_timer, APP_TIMER_MODE_SINGLE_SHOT, web_link_timeout));
    if (tag_emulation_load_config()) tag_emulation_load_data();
}

/**
 * Save the tag data (written from RAM to Flash)
 */
bool tag_emulation_save(void) {
    // Only boot recovery may reload both sides: no live images were exposed.
    // Runtime rollback must instead keep the dirty peer and retry in place.
    bool recovering = !config_trusted && boot_recovery_pending;
    if (recovering && !tag_emulation_load_config()) return false;
    bool ready = !recovering || tag_emulation_load_data();
    bool saved = ready && tag_emulation_save_data() && tag_emulation_save_config();
    if (recovering && get_device_mode() == DEVICE_MODE_TAG) {
        for (unsigned side = TAG_SENSE_LF; side <= TAG_SENSE_HF; side++)
            if (slot_sense_requested[side]) tag_emulation_sense_switch(side, true);
    }
    return saved;
}

/**
 * Get the currently activated card slot index
 */
uint8_t tag_emulation_get_slot(void) {
    return slotConfig.active_slot;
}

/**
 * Set the currently activated card slot index
 */
void tag_emulation_set_slot(uint8_t index) {
    slotConfig.active_slot = index;  // Re -set to the new switched card slot
    rgb_marquee_reset();             // force animation color refresh according to new slot
}

/**
 * Determine whether the specified card slot is enabled
 */
bool is_slot_enabled(uint8_t slot, tag_sense_type_t sense_type) {
    if (sense_type == TAG_SENSE_LF) {
        return slotConfig.slots[slot].enabled_lf;
    }
    if (sense_type == TAG_SENSE_HF) {
        return slotConfig.slots[slot].enabled_hf;
    }
    return false;
}

/**
 * Set whether the specified card slot is enabled
 */
void tag_emulation_slot_set_enable(uint8_t slot, tag_sense_type_t sense_type, bool enable) {
    if (!tag_emulation_config_trusted()) return;
    // Set the capacity of the corresponding card slot directly
    if (sense_type == TAG_SENSE_LF) {
        slotConfig.slots[slot].enabled_lf = enable;
    }
    if (sense_type == TAG_SENSE_HF) {
        slotConfig.slots[slot].enabled_hf = enable;
#if defined(PROJECT_CHAMELEON_ULTRA)
        if (slot == tag_emulation_get_slot() &&
                (slotConfig.slots[slot].tag_hf == TAG_TYPE_ST25TB512_AT ||
                 slotConfig.slots[slot].tag_hf == TAG_TYPE_SLIX_L ||
                 slotConfig.slots[slot].tag_hf == TAG_TYPE_SLIX ||
                 slotConfig.slots[slot].tag_hf == TAG_TYPE_PICOPASS))
            tag_emulation_sense_switch(TAG_SENSE_HF, enable && get_device_mode() == DEVICE_MODE_TAG);
#endif
    }
}

/**
 * Find the next valid card slot
 */
uint8_t tag_emulation_slot_find_next(uint8_t slot_now) {
    uint8_t start_slot = (slot_now + 1 == TAG_MAX_SLOT_NUM) ? 0 : slot_now + 1;
    for (uint8_t i = start_slot;;) {
        if (i == slot_now) return slot_now;                                              // No other activated card slots were found after a loop
        if (slotConfig.slots[i].enabled_hf || slotConfig.slots[i].enabled_lf) return i;  // Check whether the card slot that is currently traversed is enabled, so that the capacity determines that the current card slot is the card slot that can effectively enable capacity
        i++;
        if (i == TAG_MAX_SLOT_NUM) {  // Continue the next cycle
            i = 0;
        }
    }
    return slot_now;  // If you cannot find it, the specified return value of the pass is returned by default
}

/**
 * Find the previous valid card slot
 */
uint8_t tag_emulation_slot_find_prev(uint8_t slot_now) {
    uint8_t start_slot = (slot_now == 0) ? (TAG_MAX_SLOT_NUM - 1) : slot_now - 1;
    for (uint8_t i = start_slot;;) {
        if (i == slot_now) return slot_now;                                              // No other activated card slots were found after a loop
        if (slotConfig.slots[i].enabled_hf || slotConfig.slots[i].enabled_lf) return i;  // Check whether the card slot that is currently traversed is enabled, so that the capacity determines that the current card slot is the card slot that can effectively enable capacity
        if (i == 0) {                                                                    // Continue the next cycle
            i = TAG_MAX_SLOT_NUM - 1;
        } else {
            i--;
        }
    }
    return slot_now;  // If you cannot find it, the specified return value of the pass is returned by default
}

/**
 * Set the card specified by the specified card slot card slot card type card to the specified type
 */
bool tag_emulation_change_type(uint8_t slot, tag_specific_type_t tag_type) {
    if (!tag_emulation_config_trusted() || slot >= TAG_MAX_SLOT_NUM) return false;
    tag_sense_type_t sense = get_sense_type_from_tag_type(tag_type);
    if (sense == TAG_SENSE_NO) return false;
    tag_specific_type_t committed = sense == TAG_SENSE_HF ?
        slotConfig.slots[slot].tag_hf : slotConfig.slots[slot].tag_lf;
    if (!committed && !tag_emulation_side_empty(slot, sense)) return false;
    if (slot == tag_emulation_get_slot()) {
        if (committed == tag_type) return reload_active_side(slot, sense, tag_type, NULL);
        if (!pause_slot_side(sense)) return false;
    }
    // Never infer a new protocol from the size or contents of an old record.
    pending_type[slot][sense] = committed == tag_type ? TAG_TYPE_UNDEFINED : tag_type;
    return true;
}

void tag_emulation_sense_hold(bool hold) {
    slot_sense_held = hold;
    tag_emulation_sense_switch(TAG_SENSE_HF, slot_sense_requested[TAG_SENSE_HF]);
    tag_emulation_sense_switch(TAG_SENSE_LF, slot_sense_requested[TAG_SENSE_LF]);
}

static bool sync_snapshot_buffer(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    if (type != TAG_TYPE_ST25TB512_AT && type != TAG_TYPE_SLIX_L && type != TAG_TYPE_SLIX && type != TAG_TYPE_PICOPASS) return true;
    tag_datas_savecb_t save = get_data_savecb_from_tag_type(type);
    if (!save) return false;
    int length = save(type, buffer);
    return length > 0 && length <= buffer->length;
}

uint32_t tag_emulation_place_revision(uint8_t slot, tag_sense_type_t sense) {
    if (!tag_emulation_config_trusted()) return 0;
    if (slot >= TAG_MAX_SLOT_NUM || (sense != TAG_SENSE_HF && sense != TAG_SENSE_LF)) return 0;
    tag_specific_type_t type = sense == TAG_SENSE_HF ? slotConfig.slots[slot].tag_hf : slotConfig.slots[slot].tag_lf;
    uint8_t metadata[] = {slot, sense, type >> 8, type, is_slot_enabled(slot, sense)};
    uint32_t hash = fds_hash_bytes(2166136261u, metadata, sizeof(metadata));
    fds_slot_record_map_t map;
    get_fds_map_by_slot_sense_type_for_dump(slot, sense, &map);
    hash = fds_hash_sync(map.id, map.key, hash);
    if (!hash) return 0;
    get_fds_map_by_slot_sense_type_for_nick(slot, sense, &map);
    hash = fds_hash_sync(map.id, map.key, hash);
    if (!hash) return 0;
    tag_data_buffer_t *buffer = get_buffer_by_tag_type(type);
    if (slot == tag_emulation_get_slot() && buffer) {
        // A quarantined loader cannot safely synchronize the live buffer.
        if (load_failed[sense]) return 0;
        bool resume = !web_link_active &&
            (type == TAG_TYPE_ST25TB512_AT || type == TAG_TYPE_SLIX_L || type == TAG_TYPE_SLIX || type == TAG_TYPE_PICOPASS) && get_device_mode() != DEVICE_MODE_READER &&
            !slot_sense_held && slot_sense_requested[sense];
        if (resume) tag_emulation_sense_switch(sense, false);
        // The shortcut already captured the slot before borrowing RF storage.
        hash = (web_link_active || sync_snapshot_buffer(type, buffer)) ?
            fds_hash_bytes(hash, buffer->buffer, buffer->length) : 0;
        if (resume) tag_emulation_sense_switch(sense, true);
    }
    return hash;
}

static bool write_slot_config(const tag_slot_config_t *config) {
    if (!config_trusted) return false;
    if (!fds_write_sync(FDS_EMULATION_CONFIG_FILE_ID, FDS_EMULATION_CONFIG_RECORD_KEY,
                        sizeof(*config), (void *)config)) return false;
    if (!fds_record_matches(FDS_EMULATION_CONFIG_FILE_ID, FDS_EMULATION_CONFIG_RECORD_KEY,
                            sizeof(*config), (const uint8_t *)config)) return false;
    return true;
}

static bool store_slot_config(const tag_slot_config_t *config) {
    if (!write_slot_config(config)) return false;
    slotConfig = *config;
    return true;
}

bool tag_emulation_snapshot(uint8_t slot, tag_sense_type_t sense,
    uint8_t *bytes, uint16_t *length, tag_specific_type_t *type) {
    if (!tag_emulation_config_trusted()) return false;
    if (slot >= TAG_MAX_SLOT_NUM || (sense != TAG_SENSE_HF && sense != TAG_SENSE_LF)) return false;
    *type = sense == TAG_SENSE_HF ? slotConfig.slots[slot].tag_hf : slotConfig.slots[slot].tag_lf;
    if (*type == TAG_TYPE_UNDEFINED) return false;
    if (slot != tag_emulation_get_slot()) {
        fds_slot_record_map_t map;
        get_fds_map_by_slot_sense_type_for_dump(slot, sense, &map);
        return fds_read_sync(map.id, map.key, length, bytes) && slot_record_valid(*type, bytes, *length);
    }
    if (load_failed[sense]) return false;
    tag_data_buffer_t *buffer = get_buffer_by_tag_type(*type);
    if (!buffer || *length < buffer->length) return false;
    bool resume = get_device_mode() != DEVICE_MODE_READER && !slot_sense_held && slot_sense_requested[sense];
    bool busy;
    // Field callbacks cannot start an exchange between the busy check and pause.
    CRITICAL_REGION_ENTER();
    busy = g_is_tag_emulating;
    if (!busy && resume) {
        tag_emulation_sense_switch(sense, false);
    }
    CRITICAL_REGION_EXIT();
    if (busy) {
        return false;
    }
    bool synced = sync_snapshot_buffer(*type, buffer);
    if (synced) {
        memcpy(bytes, buffer->buffer, buffer->length);
        *length = buffer->length;
    }
    if (resume) {
        tag_emulation_sense_switch(sense, true);
    }
    return synced;
}

static bool restore_slot_buffer(tag_specific_type_t type, const uint8_t *bytes, uint16_t crc) {
    if (type == TAG_TYPE_UNDEFINED) return true;
    tag_data_buffer_t *buffer = get_buffer_by_tag_type(type);
    if (!buffer) return false;
    memcpy(buffer->buffer, bytes, buffer->length);
    bool loaded = tag_emulation_load_by_buffer(type, true);
    *buffer->crc = crc;
    return loaded;
}

bool tag_emulation_slot_configure(uint8_t slot, tag_sense_type_t sense,
    tag_specific_type_t type, bool enabled, uint8_t *scratch, size_t capacity) {
    if (!tag_emulation_config_trusted()) return false;
    if (!scratch || capacity < sizeof(m_tag_data_buffer_hf)) return false;
    if (slot >= TAG_MAX_SLOT_NUM || (sense != TAG_SENSE_HF && sense != TAG_SENSE_LF) ||
        (type == TAG_TYPE_UNDEFINED ? enabled : get_sense_type_from_tag_type(type) != sense)) return false;
    tag_slot_config_t config = slotConfig;
    tag_specific_type_t previous = sense == TAG_SENSE_HF ? config.slots[slot].tag_hf : config.slots[slot].tag_lf;
    if (sense == TAG_SENSE_HF) {
        config.slots[slot].tag_hf = type; config.slots[slot].enabled_hf = enabled;
    } else {
        config.slots[slot].tag_lf = type; config.slots[slot].enabled_lf = enabled;
    }
    bool active = slot == tag_emulation_get_slot();
    bool emulating = get_device_mode() != DEVICE_MODE_READER;
    if (active && emulating) tag_emulation_sense_switch(sense, false);
    tag_data_buffer_t *buffer = get_buffer_by_tag_type(previous);
    uint16_t crc = buffer ? *buffer->crc : 0;
    // Clearing a side never loads replacement data. Keep the original live
    // buffer and its dirty state intact if the configuration write fails.
    bool reload = active && previous != type && type != TAG_TYPE_UNDEFINED;
    if (reload && buffer) memcpy(scratch, buffer->buffer, buffer->length);
    bool loaded = !reload || load_data_by_tag_type(slot, type);
    bool saved = loaded && store_slot_config(&config);
    bool ready = saved || !reload || restore_slot_buffer(previous, scratch, crc);
    if (saved && (previous != type || !type)) pending_type[slot][sense] = TAG_TYPE_UNDEFINED;
    if (active && previous != type && (saved || !ready)) load_failed[sense] = !ready;
    if (active && emulating && ready) tag_emulation_sense_switch(sense, true);
    if (saved && active) light_up_by_slot();
    return saved;
}

static bool switch_slot(uint8_t slot, uint8_t *scratch, size_t capacity, bool emulating, bool persist) {
    if (!scratch || capacity < sizeof(m_tag_data_buffer_hf) || slot >= TAG_MAX_SLOT_NUM) return false;
    uint8_t previous = tag_emulation_get_slot();
    if (emulating) tag_emulation_sense_end();
    bool saved = tag_emulation_save_data();
    if (saved) {
        uint8_t lf_backup[sizeof(m_tag_data_buffer_lf)];
        uint16_t previous_hf_crc = m_tag_data_hf_crc, previous_lf_crc = m_tag_data_lf_crc;
        memcpy(scratch, m_tag_data_buffer_hf, sizeof(m_tag_data_buffer_hf));
        memcpy(lf_backup, m_tag_data_buffer_lf, sizeof(lf_backup));
        g_is_tag_emulating = false;
        bool hf = load_data_by_tag_type(slot, slotConfig.slots[slot].tag_hf);
        bool lf = load_data_by_tag_type(slot, slotConfig.slots[slot].tag_lf);
        saved = hf && lf;
        if (saved && persist) {
            tag_slot_config_t config = slotConfig;
            config.active_slot = slot;
            saved = store_slot_config(&config);
        }
        if (!saved) {
            load_failed[TAG_SENSE_HF] = !restore_slot_buffer(slotConfig.slots[previous].tag_hf, scratch, previous_hf_crc);
            load_failed[TAG_SENSE_LF] = !restore_slot_buffer(slotConfig.slots[previous].tag_lf, lf_backup, previous_lf_crc);
        } else if (persist) {
            apply_slot_change(previous, slot);
        } else {
            tag_emulation_set_slot(slot);
        }
    }
    if (emulating) tag_emulation_sense_run();
    return saved;
}

bool tag_emulation_change_slot(uint8_t index, bool sense_disable) {
    size_t capacity;
    uint8_t *scratch = slot_switch_scratch(&capacity);
    bool changed = switch_slot(index, scratch, capacity, sense_disable, false);
    memset(scratch, 0, capacity);
    return changed;
}

bool tag_emulation_select_checked(uint8_t slot, uint8_t *scratch, size_t capacity) {
    return switch_slot(slot, scratch, capacity, get_device_mode() != DEVICE_MODE_READER, true);
}
