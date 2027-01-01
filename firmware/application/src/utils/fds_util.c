#include "fds_util.h"
#include "fds_internal_defs.h"
#include "bsp_wdt.h"
#include "app_util.h"
#include "app_util_platform.h"
#include "nrf_sdh.h"
#include "nrf_soc.h"

#define NRF_LOG_MODULE_NAME fds_sync
#include "nrf_log.h"
#include "nrf_log_ctrl.h"
#include "nrf_log_default_backends.h"
NRF_LOG_MODULE_REGISTER();


// GC events have no request ID. Keep a single outstanding collection across
// the SDK peer manager and synchronous callers, independent of record I/O.
static volatile enum { GC_IDLE, GC_BLE, GC_SYNC, GC_OK, GC_FAILED } gc_state;
ret_code_t __real_fds_gc(void);

static struct {
    fds_record_desc_t desc;
    uint16_t id;
    uint16_t key;
    volatile unsigned event;
    volatile bool waiting;
    volatile bool success;
    volatile bool failed;
} fds_operation_info;

static ret_code_t fds_lookup(uint16_t id, uint16_t key, fds_record_desc_t *desc) {
    fds_find_token_t token = {0};
    ret_code_t found = fds_record_find(id, key, desc, &token);
    if (found != NRF_SUCCESS) return found;
    // An interrupted update can leave two valid records in either order.
    fds_record_desc_t extra;
    return fds_record_find(id, key, &extra, &token) == FDS_ERR_NOT_FOUND ?
           NRF_SUCCESS : FDS_ERR_INTERNAL;
}

bool fds_is_exists(uint16_t id, uint16_t key) {
    fds_record_desc_t desc;
    // A lookup failure must never authorize creating a factory image.
    return fds_lookup(id, key, &desc) != FDS_ERR_NOT_FOUND;
}

static uint32_t read_descriptor(fds_record_desc_t *desc, uint16_t *length, uint8_t *buffer) {
    uint16_t capacity = *length;
    *length = 0;
    fds_flash_record_t record;
    if (fds_record_open(desc, &record) != NRF_SUCCESS) return FDS_ERR_INTERNAL;
    size_t size = record.p_header->length_words * 4u;
    if (size <= capacity) memcpy(buffer, record.p_data, size);
    if (fds_record_close(desc) != NRF_SUCCESS || size > capacity) return FDS_ERR_INTERNAL;
    *length = size;
    return NRF_SUCCESS;
}

uint32_t fds_read_result(uint16_t id, uint16_t key, uint16_t *length, uint8_t *buffer) {
    fds_record_desc_t desc;
    ret_code_t found = fds_lookup(id, key, &desc);
    if (found == NRF_SUCCESS) return read_descriptor(&desc, length, buffer);
    *length = 0;
    return found;
}

// Older firmware could update an undo record with its own bytes. The caller
// must validate this candidate and confirm every copy before applying it.
uint32_t fds_read_journal_candidate(uint16_t id, uint16_t key, uint16_t *length, uint8_t *buffer) {
    fds_find_token_t token = {0};
    fds_record_desc_t desc;
    ret_code_t found = fds_record_find(id, key, &desc, &token);
    if (found == NRF_SUCCESS) return read_descriptor(&desc, length, buffer);
    *length = 0;
    return found;
}

bool fds_read_sync(uint16_t id, uint16_t key, uint16_t *length, uint8_t *buffer) {
    return fds_read_result(id, key, length, buffer) == NRF_SUCCESS;
}

// Compare in place to avoid a second HF-sized buffer on the button stack.
static bool descriptor_matches(fds_record_desc_t *desc, uint16_t length, const uint8_t *bytes) {
    fds_flash_record_t record;
    if (fds_record_open(desc, &record) != NRF_SUCCESS) return false;
    bool matches = record.p_header->length_words == (length + 3u) / 4u &&
                   !memcmp(record.p_data, bytes, length);
    return fds_record_close(desc) == NRF_SUCCESS && matches;
}

bool fds_record_matches(uint16_t id, uint16_t key, uint16_t length, const uint8_t *bytes) {
    fds_record_desc_t desc;
    return fds_lookup(id, key, &desc) == NRF_SUCCESS && descriptor_matches(&desc, length, bytes);
}

uint32_t fds_hash_bytes(uint32_t hash, const uint8_t *bytes, size_t size) {
    hash = (hash ^ size) * 16777619u;
    for (size_t i = 0; i < size; i++) hash = (hash ^ bytes[i]) * 16777619u;
    return hash;
}

uint32_t fds_hash_sync(uint16_t id, uint16_t key, uint32_t hash) {
    fds_record_desc_t desc;
    ret_code_t found = fds_lookup(id, key, &desc);
    if (found == FDS_ERR_NOT_FOUND) return fds_hash_bytes(hash, NULL, 0);
    fds_flash_record_t record;
    if (found != NRF_SUCCESS || fds_record_open(&desc, &record) != NRF_SUCCESS) return 0;
    hash = fds_hash_bytes(hash, record.p_data, record.p_header->length_words * 4u);
    return fds_record_close(&desc) == NRF_SUCCESS ? hash : 0;
}

static ret_code_t fds_write_record_nogc(uint16_t id, uint16_t key, uint16_t words, void *buffer, bool create_only) {
    fds_record_t record = {
        .file_id = id, .key = key,
        .data = { .p_data = buffer, .length_words = words }
    };
    // The SDK fills the descriptor with the new record ID before starting
    // the queue, including when the completion runs inside the call.
    fds_record_desc_t *desc = &fds_operation_info.desc;
    ret_code_t found = fds_lookup(id, key, desc);
    if (found != NRF_SUCCESS && found != FDS_ERR_NOT_FOUND) return found;
    if (found == NRF_SUCCESS) {
        if (create_only) return FDS_ERR_INTERNAL;
        fds_operation_info.event = FDS_EVT_UPDATE;
        return fds_record_update(desc, &record);
    }
    fds_operation_info.event = FDS_EVT_WRITE;
    return fds_record_write(desc, &record);
}

static bool begin_record_operation(void) {
    bool available;
    CRITICAL_REGION_ENTER();
    available = !fds_operation_info.waiting;
    if (available) {
        fds_operation_info.event = FDS_EVT_INIT;
        fds_operation_info.success = false;
        fds_operation_info.failed = false;
        fds_operation_info.waiting = true;
    }
    CRITICAL_REGION_EXIT();
    return available;
}

static bool finish_record_operation(ret_code_t result) {
    if (result == NRF_SUCCESS) {
        while (!fds_operation_info.success && !fds_operation_info.failed) __NOP();
    }
    bool ok = result == NRF_SUCCESS && fds_operation_info.success && !fds_operation_info.failed;
    fds_operation_info.waiting = false;
    return ok;
}

static bool fds_write_wait(uint16_t id, uint16_t key, uint16_t length, void *buffer,
                           bool create_only, uint32_t *created_id) {
    if (created_id) *created_id = 0;
    if (!length || !begin_record_operation()) return false;
    fds_operation_info.id = id;
    fds_operation_info.key = key;
    uint16_t words = (length + 3u) / 4u;
    ret_code_t result = fds_write_record_nogc(id, key, words, buffer, create_only);
    if (result == FDS_ERR_NO_SPACE_IN_FLASH && fds_gc_sync()) {
        result = fds_write_record_nogc(id, key, words, buffer, create_only);
    }
    uint32_t record_id = fds_operation_info.desc.record_id;
    bool completed = finish_record_operation(result);
    if (completed && created_id) *created_id = record_id;
    return completed;
}

// Compare while the caller still owns the exact source, including temporary
// factory images. A completed update alone cannot prove which bytes survived.
bool fds_write_sync(uint16_t id, uint16_t key, uint16_t length, void *buffer) {
    return fds_write_wait(id, key, length, buffer, false, NULL) && fds_record_matches(id, key, length, buffer);
}

bool fds_create_sync(uint16_t id, uint16_t key, uint16_t length, void *buffer, bool *created) {
    bool written = fds_write_wait(id, key, length, buffer, true, NULL);
    if (created) *created = written;
    return written && fds_record_matches(id, key, length, buffer);
}

static bool delete_one_sync(fds_record_desc_t *desc) {
    if (!begin_record_operation()) return false;
    fds_operation_info.desc = *desc;
    fds_operation_info.event = FDS_EVT_DEL_RECORD;
    return finish_record_operation(fds_record_delete(desc));
}

// Never update an undo record. Only definitive absence permits creation.
// Collapse interrupted updates from older firmware only after every copy
// has been read, closed and compared with the validated candidate.
bool fds_ensure_journal(uint16_t id, uint16_t key, uint16_t length, uint8_t *bytes) {
    uint32_t last_id = 0;
    bool deleted = false;
    for (;;) {
        fds_find_token_t token = {0};
        fds_record_desc_t desc, extra = {0};
        unsigned count = 0;
        ret_code_t status;
        while ((status = fds_record_find(id, key, &desc, &token)) == NRF_SUCCESS) {
            if (!descriptor_matches(&desc, length, bytes)) return false;
            if (++count == 2) extra = desc;
        }
        if (status != FDS_ERR_NOT_FOUND) return false;
        if (!count) return !deleted && fds_create_sync(id, key, length, bytes, NULL);
        if (count == 1) return true;
        if (deleted && extra.record_id == last_id) return false;
        last_id = extra.record_id;
        if (!delete_one_sync(&extra)) return false;
        deleted = true;
    }
}

// Only use under a verified, durable undo record. Collapse duplicate versions
// before restoring the intended bytes. Restart enumeration after each delete
// because FDS can move records. A repeated record ID means no progress.
bool fds_restore_journaled(uint16_t id, uint16_t key, uint16_t length, uint8_t *bytes) {
    uint32_t last_id = 0;
    bool deleted = false;
    for (;;) {
        fds_find_token_t token = {0};
        fds_record_desc_t first, extra;
        ret_code_t status = fds_record_find(id, key, &first, &token);
        if (status == FDS_ERR_NOT_FOUND) break;
        if (status != NRF_SUCCESS) return false;
        status = fds_record_find(id, key, &extra, &token);
        if (status == FDS_ERR_NOT_FOUND) break;
        if (status != NRF_SUCCESS || (deleted && extra.record_id == last_id)) return false;
        last_id = extra.record_id;
        if (!delete_one_sync(&extra)) return false;
        deleted = true;
    }
    if (!length) return fds_delete_sync(id, key);
    return fds_record_matches(id, key, length, bytes) || fds_write_sync(id, key, length, bytes);
}

bool fds_create_tracked(uint16_t id, uint16_t key, uint16_t length, void *buffer, uint32_t *created_id) {
    return fds_write_wait(id, key, length, buffer, true, created_id) &&
           fds_record_matches(id, key, length, buffer);
}

// Only the exact generation acknowledged by our create may be removed.
// A fresh boot has no such receipt, so an unexpected survivor stays guarded.
bool fds_check_creation(uint16_t id, uint16_t key, uint32_t created_id, bool commit) {
    fds_record_desc_t desc;
    ret_code_t result = fds_lookup(id, key, &desc);
    if (result == FDS_ERR_NOT_FOUND) return !commit;
    if (result != NRF_SUCCESS || !created_id || desc.record_id != created_id) return false;
    return commit || (delete_one_sync(&desc) && fds_lookup(id, key, &desc) == FDS_ERR_NOT_FOUND);
}

static bool delete_unique(uint16_t id, uint16_t key, bool allow_absent) {
    fds_record_desc_t desc;
    // Ambiguous occupancy must survive an unsuccessful delete unchanged.
    ret_code_t result = fds_lookup(id, key, &desc);
    if (result == FDS_ERR_NOT_FOUND) return allow_absent;
    if (result != NRF_SUCCESS || !delete_one_sync(&desc)) return false;

    // Only a fresh NOT_FOUND proves absence. Do not loop on an acknowledged
    // deletion that left the original record (or another matching record).
    return fds_lookup(id, key, &desc) == FDS_ERR_NOT_FOUND;
}

// 1021 requires an actual deletion. Idempotent clear also accepts absence.
bool fds_delete_existing(uint16_t id, uint16_t key) {
    return delete_unique(id, key, false);
}

bool fds_delete_sync(uint16_t id, uint16_t key) {
    return delete_unique(id, key, true);
}

static void fds_evt_handler(fds_evt_t const *evt) {
    if (evt->id == FDS_EVT_INIT) {
        APP_ERROR_CHECK(evt->result);
        return;
    }
    if (evt->id == FDS_EVT_GC) {
        if (gc_state == GC_BLE) gc_state = GC_IDLE;
        else if (gc_state == GC_SYNC) gc_state = evt->result == NRF_SUCCESS ? GC_OK : GC_FAILED;
        return;
    }
    if (!fds_operation_info.waiting || evt->id != fds_operation_info.event) return;
    if (evt->id == FDS_EVT_DEL_RECORD) {
        // Iterated records only guarantee the unique ID.
        if (evt->del.record_id != fds_operation_info.desc.record_id) return;
    } else if (evt->id == FDS_EVT_WRITE || evt->id == FDS_EVT_UPDATE) {
        if (evt->write.file_id != fds_operation_info.id ||
                evt->write.record_key != fds_operation_info.key ||
                evt->write.record_id != fds_operation_info.desc.record_id) return;
    } else {
        return;
    }
    if (evt->result == NRF_SUCCESS) fds_operation_info.success = true;
    else fds_operation_info.failed = true;
}

static bool fds_recover_empty_swap(void) {
    /* Promoting an empty page to swap must leave at least one data page. */
    enum { MIN_DATA_PAGES_FOR_REPAIR = 2 };
    /* A legacy DFU bootloader can stage its replacement over the old swap.
     * Reuse only a data page with no records at all. Never erase a record or
     * an unrecognized page, and never issue synchronous writes with SD on. */
    if (nrf_sdh_is_enabled()) return false;
    uintptr_t end = BOOTLOADER_ADDRESS;
    size_t page_bytes = FDS_VIRTUAL_PAGE_SIZE * sizeof(uint32_t);
    size_t physical_bytes = NRF_FICR->CODEPAGESIZE;
    size_t reserved = FDS_VIRTUAL_PAGES_RESERVED * page_bytes;
    if (!physical_bytes || page_bytes % physical_bytes ||
        end == FDS_ERASED_WORD || end < reserved + FDS_VIRTUAL_PAGES * page_bytes)
        return false;
    uintptr_t start = end - reserved - FDS_VIRTUAL_PAGES * page_bytes;
    uint32_t *empty = NULL;
    unsigned data_pages = 0;
    for (unsigned i = 0; i < FDS_VIRTUAL_PAGES; i++) {
        uint32_t *page = (uint32_t *)(start + i * page_bytes);
        if (page[FDS_PAGE_TAG_WORD_0] == FDS_ERASED_WORD || page[FDS_PAGE_TAG_WORD_0] == FDS_PAGE_TAG_MAGIC) {
            unsigned word = FDS_PAGE_TAG_WORD_1;
            while (word < FDS_VIRTUAL_PAGE_SIZE && page[word] == FDS_ERASED_WORD) word++;
            /* FDS already knows how to use an erased or partially tagged page. */
            if (word == FDS_VIRTUAL_PAGE_SIZE) return false;
        }
        if (page[FDS_PAGE_TAG_WORD_0] != FDS_PAGE_TAG_MAGIC) continue;
        if (page[FDS_PAGE_TAG_WORD_1] == FDS_PAGE_TAG_SWAP) return false;
        if (page[FDS_PAGE_TAG_WORD_1] != FDS_PAGE_TAG_DATA) continue;
        data_pages++;
        unsigned word = FDS_PAGE_TAG_SIZE;
        while (word < FDS_VIRTUAL_PAGE_SIZE && page[word] == FDS_ERASED_WORD) word++;
        if (word == FDS_VIRTUAL_PAGE_SIZE) empty = page;
    }
    if (data_pages < MIN_DATA_PAGES_FOR_REPAIR || !empty) return false;
    /* Only the first physical page holds the tag; the rest is already erased.
     * A reset after this erase leaves a blank page FDS can tag on its own. */
    if (sd_flash_page_erase((uintptr_t)empty / physical_bytes) != NRF_SUCCESS)
        return false;
    uint32_t tag[FDS_PAGE_TAG_SIZE] = {FDS_PAGE_TAG_MAGIC, FDS_PAGE_TAG_SWAP};
    if (sd_flash_write(empty, tag, FDS_PAGE_TAG_SIZE) != NRF_SUCCESS) return false;
    return memcmp(empty, tag, sizeof(tag)) == 0;
}

/** Initialize FDS after recovering a missing swap when an empty data page exists. */
void fds_util_init() {
    // reset waiting flag
    fds_operation_info.waiting = false;
    //Register the incident first
    ret_code_t err_code = fds_register(fds_evt_handler);
    APP_ERROR_CHECK(err_code);
    /* Scan before fds_init(): SDK pages_init() assumes one swap exists and can
     * otherwise index past its FDS_VIRTUAL_PAGES - 1 data-page array. */
    (void)fds_recover_empty_swap();
    //Start the initialization FDS library
    err_code = fds_init();
    APP_ERROR_CHECK(err_code);
}

static ret_code_t start_gc(bool sync) {
    bool available;
    CRITICAL_REGION_ENTER();
    available = gc_state == GC_IDLE;
    if (available) gc_state = sync ? GC_SYNC : GC_BLE;
    CRITICAL_REGION_EXIT();
    if (!available) return FDS_ERR_NO_SPACE_IN_QUEUES;
    ret_code_t result = __real_fds_gc();
    if (result != NRF_SUCCESS) gc_state = GC_IDLE;
    return result;
}

// Peer manager handles queue-full by deferring collection. Never wait in BLE.
ret_code_t __wrap_fds_gc(void) {
    return start_gc(false);
}

bool fds_gc_sync(void) {
    if (start_gc(true) != NRF_SUCCESS) return false;
    while (gc_state == GC_SYNC) __NOP();
    bool ok = gc_state == GC_OK;
    gc_state = GC_IDLE;
    return ok;
}

bool fds_wipe(void) {
    for (;;) {
        fds_find_token_t tok = {0};
        fds_record_desc_t desc = {0};
        ret_code_t result = fds_record_iterate(&desc, &tok);
        if (result == FDS_ERR_NOT_FOUND) return fds_gc_sync();
        if (result != NRF_SUCCESS || !delete_one_sync(&desc)) return false;
        bsp_wdt_feed();
    }
}
