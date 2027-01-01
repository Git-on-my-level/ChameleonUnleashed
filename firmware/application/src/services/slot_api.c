#include "slot_api.h"
#include "dataframe.h"
#include "slot_image.h"
#include "desfire_model.h"
#include "app_status.h"
#include "fds_util.h"
#include "fds_ids.h"
#include "rfid_main.h"
#include "tag_persistence.h"
#include <string.h>

// A legacy factory callback writes the real dump before its loader runs.
// Keep the old flash bytes independent of the live (possibly shadow) buffer.
// No transfer can borrow this workspace while rollback is pending.
typedef struct {
    uint32_t checksum;
    uint8_t slot, sense;
    uint16_t dump_len;
    uint32_t config_len;
    _Alignas(4) uint8_t config[sizeof(tag_slot_config_t)];
    _Alignas(4) uint8_t dump[SLOT_IMAGE_MAX_BYTES];
} factory_undo_t;
static union {
    uint8_t wire[SLOT_IMAGE_MAX_BYTES];
    factory_undo_t undo;
} workspace;
static uint8_t *const wire = workspace.wire;
static uint32_t native_words[(SLOT_IMAGE_MAX_BYTES + 3) / 4];
static uint16_t total, received;
static uint32_t expected_revision;
static uint8_t target;
static tag_sense_type_t target_sense;
static enum {
    EMPTY, SNAPSHOT, SERIAL_SNAPSHOT, UPLOAD, SERIAL_UPLOAD, CLEAR_ROLLBACK,
    FACTORY_WRITE, FACTORY_ROLLBACK, FACTORY_CLEANUP
} state;
static struct {
    uint32_t name[9];
    uint16_t dump_len, name_len;
    uint8_t slot, sense;
} rollback;
static uint32_t factory_created_id;
static uint32_t journal_created_id;
static uint32_t snapshot_id;
static data_source_t serial_owner;
static uint32_t serial_generation;

static void bind_serial_transfer(void) {
    serial_owner = data_frame_source();
    serial_generation = data_frame_request_generation();
}

// Disconnect increments the source generation in interrupt context. Release
// only its serial transfer on the main loop, never a web or recovery record.
void slot_serial_poll(void) {
    if ((state == SERIAL_SNAPSHOT || state == SERIAL_UPLOAD) &&
            serial_generation != data_frame_generation(serial_owner))
        web_slots_reset();
}

// Main-loop operations use native_words only within a single request.
// Frozen snapshots and in-flight 1044 uploads live in wire, never here.
uint8_t *slot_switch_scratch(size_t *capacity) {
    *capacity = sizeof(native_words);
    return (uint8_t *)native_words;
}

void web_slots_reset(void) {
    if (state == FACTORY_WRITE || slot_clear_pending()) return;
    memset(native_words, 0, sizeof(native_words));
    memset(&workspace, 0, sizeof(workspace));
    memset(&rollback, 0, sizeof(rollback));
    state = EMPTY; total = received = 0;
}

static uint32_t read32(const uint8_t *bytes) {
    return (uint32_t)bytes[0] << 24 | (uint32_t)bytes[1] << 16 | (uint32_t)bytes[2] << 8 | bytes[3];
}
static unsigned read16(const uint8_t *bytes) { return (bytes[0] << 8) | bytes[1]; }
static void write16(uint8_t *bytes, unsigned value) { bytes[0] = value >> 8; bytes[1] = value; }
static api_response_t response(unsigned status, size_t size) {
    return (api_response_t){status, "application/octet-stream", size};
}
static api_response_t outcome(bool success, uint8_t *output) {
    output[0] = 0; output[1] = success ? STATUS_SUCCESS : STATUS_FLASH_WRITE_FAIL;
    return response(200, 2);
}

static bool valid_target(const uint8_t *body, size_t size) {
    return size >= 2 && body[0] < TAG_MAX_SLOT_NUM &&
        (body[1] == TAG_SENSE_HF || body[1] == TAG_SENSE_LF);
}

static bool valid_name(const uint8_t *bytes, size_t size) {
    if (!size || size > 32) return false;
    for (size_t i = 0; i < size;) {
        unsigned c = bytes[i++], more, value;
        if (c < 0x80) { if (c < 32 || c == 127) return false; continue; }
        if (c >= 0xc2 && c <= 0xdf) { more = 1; value = c & 31; }
        else if (c >= 0xe0 && c <= 0xef) { more = 2; value = c & 15; }
        else if (c >= 0xf0 && c <= 0xf4) { more = 3; value = c & 7; }
        else return false;
        if (i + more > size) return false;
        unsigned count = more;
        while (more--) {
            unsigned next = bytes[i++];
            if ((next & 0xc0) != 0x80) return false;
            value = (value << 6) | (next & 63);
        }
        if ((count == 2 && value < 0x800) || (count == 3 && value < 0x10000) ||
            value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff)) return false;
    }
    return true;
}

static bool save_name(uint8_t slot, tag_sense_type_t sense, const uint8_t *name, size_t size, bool replacing) {
    uint8_t bytes[36] = {0};
    bytes[0] = size; memcpy(bytes + 1, name, size);
    fds_slot_record_map_t map;
    get_fds_map_by_slot_sense_type_for_nick(slot, sense, &map);
    bool saved_name = replacing ? fds_write_sync(map.id, map.key, sizeof(bytes), bytes) :
                                  fds_create_sync(map.id, map.key, sizeof(bytes), bytes, NULL);
    if (!saved_name) return false;
    uint8_t saved[36]; uint16_t length = sizeof(saved);
    return fds_read_sync(map.id, map.key, &length, saved) && length == sizeof(saved) &&
        !memcmp(saved, bytes, sizeof(bytes));
}

static bool valid_saved_image(uint8_t slot, tag_sense_type_t sense, tag_specific_type_t type) {
    if (type == TAG_TYPE_UNDEFINED) return true;
    fds_slot_record_map_t map;
    get_fds_map_by_slot_sense_type_for_dump(slot, sense, &map);
    uint16_t length = sizeof(native_words), encoded;
    if (!fds_read_sync(map.id, map.key, &length, (uint8_t *)native_words)) return false;
    slot_image_shape_t shape;
    // Other native families retain their own load callback's size validation.
    if (!slot_image_shape(type, &shape)) return true;
    if (type == TAG_TYPE_DESFIRE) shape.native_bytes = desfire_image_size((uint8_t *)native_words, length);
    return length == shape.native_bytes &&
        slot_image_encode(type, (uint8_t *)native_words, length, wire, sizeof(workspace.wire), &encoded) &&
        slot_image_decode(wire, encoded, (uint8_t *)native_words, sizeof(native_words), &shape);
}

static bool capture(uint8_t slot, tag_sense_type_t sense) {
    web_slots_reset();
    uint16_t length = sizeof(native_words);
    tag_specific_type_t type;
    bool saved = tag_emulation_snapshot(slot, sense, (uint8_t *)native_words, &length, &type) &&
        slot_image_encode(type, (uint8_t *)native_words, length, wire, sizeof(workspace.wire), &total);
    memset(native_words, 0, sizeof(native_words));
    return saved;
}

/* Serial: open [slot,sense] -> [id BE32,size BE16], read [id,offset BE16,
 * count BE16] -> bytes, close [id] -> empty. HTTP and serial share the same
 * storage; a reset or another open invalidates the previous serial id. */
uint16_t slot_snapshot_request(const uint8_t *body, size_t size, uint8_t *output,
    size_t capacity, uint16_t *length) {
    *length = 0;
    if (!tag_emulation_config_trusted()) return STATUS_FLASH_READ_FAIL;
    slot_serial_poll();
    if (size == 2) {
        if (!valid_target(body, size) || capacity < 6) {
            return STATUS_PAR_ERR;
        }
        if (g_is_tag_emulating || snapshot_id == UINT32_MAX) {
            return STATUS_BUSY;
        }
        if (!capture(body[0], body[1])) {
            return g_is_tag_emulating ? STATUS_BUSY : STATUS_INVALID_SLOT_TYPE;
        }
        snapshot_id++;
        bind_serial_transfer();
        state = SERIAL_SNAPSHOT;
        for (unsigned i = 0; i < 4; i++) {
            output[i] = snapshot_id >> (24 - 8 * i);
        }
        write16(output + 4, total);
        *length = 6;
        return STATUS_SUCCESS;
    }
    if (size != 4 && size != 8) {
        return STATUS_PAR_ERR;
    }
    if (state != SERIAL_SNAPSHOT || serial_owner != data_frame_source() || read32(body) != snapshot_id) {
        return STATUS_BUSY;
    }
    if (size == 4) {
        web_slots_reset();
        return STATUS_SUCCESS;
    }
    unsigned offset = read16(body + 4);
    unsigned count = read16(body + 6);
    if (!count || count > capacity || offset + count > total) {
        return STATUS_PAR_ERR;
    }
    memcpy(output, wire + offset, count);
    *length = count;
    return STATUS_SUCCESS;
}

static bool matches_revision(uint8_t slot, tag_sense_type_t sense, uint32_t expected) {
    return expected && expected == tag_emulation_place_revision(slot, sense);
}

static api_response_t open_snapshot(const uint8_t *body, size_t size, uint8_t *output) {
    if ((size != 2 && size != 6) || !valid_target(body, size)) return response(400, 0);
    if (size == 6 && !matches_revision(body[0], body[1], read32(body + 2))) return response(409, 0);
    if (!capture(body[0], body[1])) return response(422, 0);
    state = SNAPSHOT;
    write16(output, total);
    uint32_t revision = tag_emulation_place_revision(body[0], body[1]);
    if (!revision) { web_slots_reset(); return response(500, 0); }
    for (unsigned i = 0; i < 4; i++) output[2 + i] = revision >> (24 - 8 * i);
    return response(200, 6);
}

// A revision can include an orphan. An unconfigured side must also be physically vacant.
static bool slot_target_ready(uint8_t slot, tag_sense_type_t sense, bool *replacing) {
    tag_slot_specific_type_t types;
    tag_emulation_get_specific_types_by_slot(slot, &types);
    bool occupied = (sense == TAG_SENSE_HF ? types.tag_hf : types.tag_lf) != TAG_TYPE_UNDEFINED;
    if (replacing) *replacing = occupied;
    return occupied || tag_emulation_side_empty(slot, sense);
}

static api_response_t commit_upload(const uint8_t *body, size_t size, uint8_t *output) {
    if (received != total) return response(409, 0);
    if (size < 2 || body[0] > 1 || size != (size_t)body[1] + 2 ||
            (body[1] == 0 ? state != SERIAL_UPLOAD : !valid_name(body + 2, body[1]))) return response(400, 0);
    bool replacing;
    if (!slot_target_ready(target, target_sense, &replacing) ||
        expected_revision != tag_emulation_place_revision(target, target_sense)) {
        web_slots_reset(); return response(409, 0);
    }
    slot_image_shape_t shape;
    if (!slot_image_decode(wire, total, (uint8_t *)native_words, sizeof(native_words), &shape) || shape.sense != target_sense) return response(400, 0);
    state = EMPTY;
    /* Persistent disable comes first: interrupted replacement must not start
     * an old type against a new buffer. The other frequency is untouched. */
    if (!tag_emulation_slot_configure(target, target_sense, TAG_TYPE_UNDEFINED, false, wire, sizeof(workspace.wire))) {
        web_slots_reset();
        return outcome(false, output);
    }
    fds_slot_record_map_t map;
    get_fds_map_by_slot_sense_type_for_dump(target, target_sense, &map);
    bool saved = replacing ? fds_write_sync(map.id, map.key, shape.native_bytes, native_words) :
                             fds_create_sync(map.id, map.key, shape.native_bytes, native_words, NULL);
    if (saved) {
        uint16_t length = sizeof(workspace.wire);
        saved = fds_read_sync(map.id, map.key, &length, wire) && length == shape.native_bytes &&
            !memcmp(wire, native_words, length);
    }
    if (saved) saved = save_name(target, target_sense, body + 2, body[1], replacing);
    if (saved) saved = tag_emulation_slot_configure(target, target_sense, shape.type, body[0], wire, sizeof(workspace.wire));
    web_slots_reset();
    return outcome(saved, output);
}

// Serial upload shares the frozen snapshot codec and checked flash commit.
// No upload frame selects a slot or writes through an implicitly active buffer.
uint16_t slot_restore_request(const uint8_t *body, size_t size, uint8_t output[4], uint16_t *length) {
    static uint8_t active;
    *length = 0;
    if (!tag_emulation_config_trusted()) return STATUS_FLASH_READ_FAIL;
    slot_serial_poll();
    if (!size) return STATUS_PAR_ERR;
    if (g_is_tag_emulating) return STATUS_BUSY;
    if (body[0] == 0) { // Plan: slot, sense, expected type, incoming type
        if (size != 7 || !valid_target(body + 1, size - 1)) return STATUS_PAR_ERR;
        tag_slot_specific_type_t types;
        tag_emulation_get_specific_types_by_slot(body[1], &types);
        if (read16(body + 3) != (body[2] == TAG_SENSE_HF ? types.tag_hf : types.tag_lf) ||
            !slot_target_ready(body[1], body[2], NULL)) return STATUS_BUSY;
        slot_image_shape_t shape;
        if (!slot_image_shape(read16(body + 5), &shape) || shape.sense != body[2] ||
                !get_buffer_by_tag_type(shape.type)) return STATUS_INVALID_SLOT_TYPE;
        uint32_t revision = tag_emulation_place_revision(body[1], body[2]);
        if (!revision) return STATUS_FLASH_READ_FAIL;
        for (unsigned i = 0; i < 4; i++) output[i] = revision >> (24 - 8*i);
        *length = 4;
        return STATUS_SUCCESS;
    }
    if (body[0] == 1) { // Begin: slot, sense, total, approved revision
        if (size != 9 || !valid_target(body + 1, size - 1) ||
                read16(body + 3) < 9 || read16(body + 3) > sizeof(workspace.wire)) return STATUS_PAR_ERR;
        if (!slot_target_ready(body[1], body[2], NULL) || snapshot_id == UINT32_MAX || !read32(body + 5) ||
                read32(body + 5) != tag_emulation_place_revision(body[1], body[2])) return STATUS_BUSY;
        web_slots_reset();
        active = tag_emulation_get_slot();
        target = body[1]; target_sense = body[2]; total = read16(body + 3);
        expected_revision = read32(body + 5);
        bind_serial_transfer();
        state = SERIAL_UPLOAD;
        snapshot_id++;
        for (unsigned i = 0; i < 4; i++) output[i] = snapshot_id >> (24 - 8*i);
        *length = 4;
        return STATUS_SUCCESS;
    }
    if (size < 5 || state != SERIAL_UPLOAD || serial_owner != data_frame_source() || read32(body + 1) != snapshot_id) return STATUS_BUSY;
    if (active != tag_emulation_get_slot()) {
        web_slots_reset();
        return STATUS_BUSY;
    }
    if (body[0] == 2) { // Chunk: token, offset, bytes
        if (size <= 7 || read16(body + 5) != received || received + size - 7 > total) return STATUS_PAR_ERR;
        memcpy(wire + received, body + 7, size - 7);
        received += size - 7;
        return STATUS_SUCCESS;
    }
    if (body[0] != 3) return STATUS_PAR_ERR;
    // Commit: token, enabled, name length, name. Recheck revision with RF held.
    tag_emulation_sense_hold(true);
    api_response_t result = commit_upload(body + 5, size - 5, output);
    tag_emulation_sense_hold(false);
    web_slots_reset();
    if (result.status == 409) return STATUS_BUSY;
    if (result.status != 200) return STATUS_PAR_ERR;
    return read16(output);
}

bool slot_clear_pending(void) {
    return state == CLEAR_ROLLBACK || state == FACTORY_ROLLBACK || state == FACTORY_CLEANUP;
}

static bool restore_record(fds_slot_record_map_t map, uint16_t length, uint8_t *bytes) {
    if (!length || fds_record_matches(map.id, map.key, length, bytes)) return true;
    // A conflicting generation that arrived during clear is not ours to replace.
    return fds_create_sync(map.id, map.key, length, bytes, NULL);
}

static uint32_t undo_checksum(const factory_undo_t *undo, uint16_t length) {
    const size_t offset = offsetof(factory_undo_t, slot);
    return fds_hash_bytes(2166136261u, (const uint8_t *)undo + offset, length - offset);
}

// Only 1005 with an undo copy of a configured dump may update a record.
// Hardware append and repairs of missing dumps always use create-only I/O.
bool slot_factory_store(uint8_t slot, uint8_t sense, uint16_t length, void *bytes) {
    bool replacing;
    if (!tag_emulation_config_trusted() || slot >= TAG_MAX_SLOT_NUM ||
        (sense != TAG_SENSE_HF && sense != TAG_SENSE_LF) ||
        !slot_target_ready(slot, sense, &replacing)) return false;
    fds_slot_record_map_t dump;
    get_fds_map_by_slot_sense_type_for_dump(slot, sense, &dump);
    if (state != FACTORY_WRITE)
        return !replacing && fds_create_sync(dump.id, dump.key, length, bytes, NULL);
    if (workspace.undo.slot != slot || workspace.undo.sense != sense || factory_created_id) return false;
    if (workspace.undo.dump_len)
        return replacing && fds_write_sync(dump.id, dump.key, length, bytes);
    return fds_create_tracked(dump.id, dump.key, length, bytes, &factory_created_id);
}

static bool check_blank_factory(const factory_undo_t *undo, bool commit) {
    fds_slot_record_map_t dump, nick;
    get_fds_map_by_slot_sense_type_for_dump(undo->slot, undo->sense, &dump);
    get_fds_map_by_slot_sense_type_for_nick(undo->slot, undo->sense, &nick);
    // An explicitly repaired, configured side can already have a nickname.
    tag_slot_config_t original;
    memcpy(&original, undo->config, sizeof(original));
    bool configured = undo->config_len && (undo->sense == TAG_SENSE_HF ?
        original.slots[undo->slot].tag_hf : original.slots[undo->slot].tag_lf);
    return (configured || !fds_is_exists(nick.id, nick.key)) &&
           fds_check_creation(dump.id, dump.key, factory_created_id, commit);
}

// Deleting the verified undo record is the commit point. Until then a boot
// or later save must restore both records, even for a shadow-mode image.
bool slot_factory_finish(bool commit) {
    factory_undo_t *undo = &workspace.undo;
    if (state != FACTORY_WRITE && (commit || (state != FACTORY_ROLLBACK && state != FACTORY_CLEANUP)))
        return false;
    if (commit && !undo->dump_len && !check_blank_factory(undo, true)) return false;
    if (!commit && state != FACTORY_CLEANUP) {
        state = FACTORY_ROLLBACK;
        // A failed delete can mean the final lookup failed after deletion.
        // Re-establish the undo record before changing either record back.
        if (!fds_ensure_journal(FDS_FACTORY_UNDO_FILE_ID, FDS_FACTORY_UNDO_RECORD_KEY,
                                offsetof(factory_undo_t, dump) + undo->dump_len, (uint8_t *)undo)) return false;
        fds_slot_record_map_t dump, config = {
            .id = FDS_EMULATION_CONFIG_FILE_ID, .key = FDS_EMULATION_CONFIG_RECORD_KEY
        };
        get_fds_map_by_slot_sense_type_for_dump(undo->slot, undo->sense, &dump);
        // Keep rollback armed if cleanup fails. Recheck both records on retry.
        if (undo->dump_len) {
            if (!fds_restore_journaled(dump.id, dump.key, undo->dump_len, undo->dump)) return false;
        } else if (!check_blank_factory(undo, false)) return false;
        if (!fds_restore_journaled(config.id, config.key, undo->config_len, undo->config)) return false;
    }
    // A new generation may have arrived during configuration recovery.
    if (!commit && !undo->dump_len && !check_blank_factory(undo, false)) return false;
    if (state == FACTORY_CLEANUP) {
        // Readback never established ownership of the surviving bytes. On
        // every retry, delete only the generation acknowledged by our write.
        if (!fds_check_creation(FDS_FACTORY_UNDO_FILE_ID, FDS_FACTORY_UNDO_RECORD_KEY,
                                journal_created_id, false)) return false;
    } else if (!fds_delete_sync(FDS_FACTORY_UNDO_FILE_ID, FDS_FACTORY_UNDO_RECORD_KEY)) return false;
    state = EMPTY;
    memset(undo, 0, sizeof(*undo));
    return true;
}

bool slot_factory_begin(uint8_t slot, uint8_t sense) {
    if (slot >= TAG_MAX_SLOT_NUM || (sense != TAG_SENSE_LF && sense != TAG_SENSE_HF)) return false;
    if (!tag_emulation_config_trusted() || state != EMPTY ||
        fds_is_exists(FDS_FACTORY_UNDO_FILE_ID, FDS_FACTORY_UNDO_RECORD_KEY)) return false;
    bool replacing;
    if (!slot_target_ready(slot, sense, &replacing)) return false;
    factory_created_id = 0;
    factory_undo_t *undo = &workspace.undo;
    memset(undo, 0, sizeof(*undo));
    undo->slot = slot;
    undo->sense = sense;
    fds_slot_record_map_t dump;
    get_fds_map_by_slot_sense_type_for_dump(slot, sense, &dump);
    uint16_t size = sizeof(undo->config);
    uint32_t result = fds_read_result(FDS_EMULATION_CONFIG_FILE_ID, FDS_EMULATION_CONFIG_RECORD_KEY,
                                      &size, undo->config);
    if (result != FDS_ERR_NOT_FOUND && (result != NRF_SUCCESS || size != sizeof(undo->config))) return false;
    undo->config_len = size;
    undo->dump_len = sizeof(undo->dump);
    result = fds_read_result(dump.id, dump.key, &undo->dump_len, undo->dump);
    if (result != FDS_ERR_NOT_FOUND && (result != NRF_SUCCESS || !undo->dump_len)) return false;
    if (!replacing && (undo->dump_len || !tag_emulation_side_empty(slot, sense))) return false;
    uint16_t length = offsetof(factory_undo_t, dump) + undo->dump_len;
    undo->checksum = undo_checksum(undo, length);
    state = FACTORY_WRITE;
    if (fds_create_tracked(FDS_FACTORY_UNDO_FILE_ID, FDS_FACTORY_UNDO_RECORD_KEY,
                           length, undo, &journal_created_id))
        return true;
    // A collision or uncertain completion gives us no authority to remove
    // an existing record. Require a matching journal before any recovery.
    if (!journal_created_id) {
        if (fds_is_exists(FDS_FACTORY_UNDO_FILE_ID, FDS_FACTORY_UNDO_RECORD_KEY)) {
            state = FACTORY_ROLLBACK;
        } else {
            state = EMPTY;
            memset(undo, 0, sizeof(*undo));
        }
        return false;
    }
    // Our write completed, but verification failed before the factory ran.
    state = FACTORY_CLEANUP;
    slot_factory_finish(false);
    return false;
}

bool slot_factory_recover(void) {
    factory_created_id = 0;
    factory_undo_t *undo = &workspace.undo;
    uint16_t length = sizeof(*undo);
    uint32_t result = fds_read_journal_candidate(FDS_FACTORY_UNDO_FILE_ID, FDS_FACTORY_UNDO_RECORD_KEY,
                                                 &length, (uint8_t *)undo);
    if (result == FDS_ERR_NOT_FOUND) {
        // The previous boot cleanup may have deleted the journal before a
        // failing final lookup. Never reinterpret a pending web clear.
        if (state == FACTORY_ROLLBACK || state == FACTORY_CLEANUP) state = EMPTY;
        return !slot_clear_pending();
    }
    if (result != NRF_SUCCESS || length < offsetof(factory_undo_t, dump) ||
        undo->slot >= TAG_MAX_SLOT_NUM || (undo->sense != TAG_SENSE_HF && undo->sense != TAG_SENSE_LF) ||
        (undo->config_len && undo->config_len != sizeof(undo->config)) ||
        length != offsetof(factory_undo_t, dump) + undo->dump_len ||
        undo->checksum != undo_checksum(undo, length)) return false;
    state = FACTORY_ROLLBACK;
    return slot_factory_finish(false);
}

// Reserve wire across disconnects and failed saves. Inactive slots, nicknames
// and the original contents of shadow images cannot be recovered from live RAM.
// Return the active side whose normal save must wait for a dump retry.
uint8_t slot_retry_clear(uint8_t active) {
    if (state == FACTORY_ROLLBACK || state == FACTORY_CLEANUP) {
        uint8_t blocked = active == workspace.undo.slot ? workspace.undo.sense : TAG_SENSE_NO;
        return slot_factory_finish(false) ? TAG_SENSE_NO : blocked;
    }
    if (!slot_clear_pending()) return TAG_SENSE_NO;
    fds_slot_record_map_t dump, nick;
    get_fds_map_by_slot_sense_type_for_dump(rollback.slot, rollback.sense, &dump);
    get_fds_map_by_slot_sense_type_for_nick(rollback.slot, rollback.sense, &nick);
    if (restore_record(dump, rollback.dump_len, wire)) rollback.dump_len = 0;
    if (restore_record(nick, rollback.name_len, (uint8_t *)rollback.name)) rollback.name_len = 0;
    if (!rollback.dump_len && !rollback.name_len) {
        state = EMPTY;
        memset(wire, 0, sizeof(workspace.wire));
        memset(&rollback, 0, sizeof(rollback));
    }
    return rollback.dump_len && active == rollback.slot ? rollback.sense : TAG_SENSE_NO;
}

static bool clear_slot(uint8_t slot, tag_sense_type_t sense) {
    fds_slot_record_map_t dump, nick;
    get_fds_map_by_slot_sense_type_for_dump(slot, sense, &dump);
    get_fds_map_by_slot_sense_type_for_nick(slot, sense, &nick);
    rollback.slot = slot;
    rollback.sense = sense;
    rollback.name_len = sizeof(rollback.name);
    rollback.dump_len = sizeof(workspace.wire);
    uint32_t n = fds_read_result(nick.id, nick.key, &rollback.name_len, (uint8_t *)rollback.name);
    uint32_t d = fds_read_result(dump.id, dump.key, &rollback.dump_len, wire);
    if ((n != NRF_SUCCESS && n != FDS_ERR_NOT_FOUND) || (d != NRF_SUCCESS && d != FDS_ERR_NOT_FOUND))
        return false;
    if (fds_delete_sync(nick.id, nick.key) && !fds_is_exists(nick.id, nick.key) &&
        fds_delete_sync(dump.id, dump.key) && !fds_is_exists(dump.id, dump.key) &&
        tag_emulation_slot_configure(slot, sense, TAG_TYPE_UNDEFINED, false,
                                     (uint8_t *)native_words, sizeof(native_words))) return true;
    state = CLEAR_ROLLBACK;
    slot_retry_clear(tag_emulation_get_slot());
    return false;
}

// 1046: [slot, sense, 0] probes physical vacancy, [slot, sense, 1] clears.
// An empty 1045 reply alone cannot prove the nickname record is absent.
uint16_t slot_clear_request(const uint8_t *body, size_t size, uint8_t *vacant, uint16_t *length) {
    *length = 0;
    if (size != 3 || !valid_target(body, size) || body[2] > 1) return STATUS_PAR_ERR;
    if (!tag_emulation_config_trusted()) return STATUS_FLASH_READ_FAIL;
    if (!body[2]) {
        *vacant = tag_emulation_side_empty(body[0], body[1]);
        *length = 1;
        return STATUS_SUCCESS;
    }
    slot_serial_poll();
    if (state != EMPTY || g_is_tag_emulating) return STATUS_BUSY;
    tag_emulation_sense_hold(true);
    bool busy = g_is_tag_emulating;
    bool saved = !busy && clear_slot(body[0], body[1]) && tag_emulation_side_empty(body[0], body[1]);
    web_slots_reset();
    tag_emulation_sense_hold(false);
    if (busy) return STATUS_BUSY;
    return saved ? STATUS_SUCCESS : STATUS_FLASH_WRITE_FAIL;
}

static api_response_t slot_request(api_operation_t operation, const uint8_t *body,
    size_t size, uint8_t *output, size_t capacity) {
    if (!tag_emulation_config_trusted() || capacity < 6) return response(500, 0);
    if (operation == API_SLOT_OPEN) return open_snapshot(body, size, output);
    if (operation == API_SLOT_READ) {
        if (state != SNAPSHOT) return response(409, 0);
        if (size != 4) return response(400, 0);
        unsigned offset = read16(body), count = read16(body + 2);
        if (!count || count > capacity || offset + count > total) return response(400, 0);
        memcpy(output, wire + offset, count);
        return response(200, count);
    }
    if (operation == API_SLOT_BEGIN) {
        if (size != 8 || !valid_target(body, size)) return response(400, 0);
        uint32_t revision = read32(body + 4);
        if (!slot_target_ready(body[0], body[1], NULL) ||
            !matches_revision(body[0], body[1], revision)) return response(409, 0);
        unsigned length = read16(body + 2);
        if (length < 9 || length > sizeof(workspace.wire)) return response(400, 0);
        web_slots_reset();
        target = body[0]; target_sense = body[1]; total = length; expected_revision = revision; state = UPLOAD;
        return response(200, 0);
    }
    if (operation == API_SLOT_WRITE) {
        if (state != UPLOAD) return response(409, 0);
        if (size <= 2 || size > 1024 || read16(body) != received || received + size - 2 > total) return response(400, 0);
        memcpy(wire + received, body + 2, size - 2); received += size - 2;
        write16(output, received);
        return response(200, 2);
    }
    if (operation == API_SLOT_COMMIT) {
        if (state != UPLOAD) return response(409, 0);
        return commit_upload(body, size, output);
    }
    if (state == UPLOAD) return response(409, 0);
    if (operation == API_SLOT_ACTIVATE) {
        if (size != 9 || body[0] >= TAG_MAX_SLOT_NUM) return response(400, 0);
        if (!matches_revision(body[0], TAG_SENSE_HF, read32(body + 1)) ||
            !matches_revision(body[0], TAG_SENSE_LF, read32(body + 5))) return response(409, 0);
        web_slots_reset();
        tag_slot_specific_type_t types;
        tag_emulation_get_specific_types_by_slot(body[0], &types);
        if (!valid_saved_image(body[0], TAG_SENSE_HF, types.tag_hf) ||
            !valid_saved_image(body[0], TAG_SENSE_LF, types.tag_lf)) {
            web_slots_reset(); return response(422, 0);
        }
        bool saved = tag_emulation_select_checked(body[0], (uint8_t *)native_words, sizeof(native_words));
        if (saved) tag_mode_enter();
        web_slots_reset();
        return outcome(saved, output);
    }
    if (operation == API_SLOT_NICK) {
        if (size < 7 || !valid_target(body, size) || !valid_name(body + 6, size - 6)) return response(400, 0);
        if (!matches_revision(body[0], body[1], read32(body + 2))) return response(409, 0);
        return outcome(save_name(body[0], body[1], body + 6, size - 6, true), output);
    }
    if (operation == API_SLOT_ENABLE) {
        if (size != 7 || !valid_target(body, size) || body[6] > 1) return response(400, 0);
        if (!matches_revision(body[0], body[1], read32(body + 2))) return response(409, 0);
        tag_slot_specific_type_t types;
        tag_emulation_get_specific_types_by_slot(body[0], &types);
        tag_specific_type_t type = body[1] == TAG_SENSE_HF ? types.tag_hf : types.tag_lf;
        if (type == TAG_TYPE_UNDEFINED) return response(422, 0);
        web_slots_reset();
        if (body[6] && !valid_saved_image(body[0], body[1], type)) {
            web_slots_reset(); return response(422, 0);
        }
        bool saved = tag_emulation_slot_configure(body[0], body[1], type, body[6], wire, sizeof(workspace.wire));
        web_slots_reset();
        return outcome(saved, output);
    }
    if (operation == API_SLOT_CLEAR) {
        if (size != 6 || !valid_target(body, size)) return response(400, 0);
        if (!matches_revision(body[0], body[1], read32(body + 2))) return response(409, 0);
        web_slots_reset();
        bool saved = clear_slot(body[0], body[1]);
        web_slots_reset();
        return outcome(saved, output);
    }
    return response(404, 0);
}

api_response_t web_slots_request(api_operation_t operation, const uint8_t *body,
    size_t size, uint8_t *output, size_t capacity) {
    tag_emulation_sense_hold(true);
    api_response_t result = slot_request(operation, body, size, output, capacity);
    tag_emulation_sense_hold(false);
    return result;
}
