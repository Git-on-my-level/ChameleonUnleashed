#ifndef FDS_UTIL_H__
#define FDS_UTIL_H__

#include "fds.h"
#include <stddef.h>


uint32_t fds_hash_bytes(uint32_t hash, const uint8_t *bytes, size_t size);
uint32_t fds_hash_sync(uint16_t id, uint16_t key, uint32_t hash);

bool fds_record_matches(uint16_t id, uint16_t key, uint16_t length, const uint8_t *bytes);
// Only a successful lookup reporting FDS_ERR_NOT_FOUND denotes absence.
uint32_t fds_read_result(uint16_t id, uint16_t key, uint16_t *length, uint8_t *buffer);
bool fds_read_sync(uint16_t id, uint16_t key, uint16_t *length, uint8_t *buffer);
// Wait for completion and verify a unique record against the caller's bytes.
bool fds_write_sync(uint16_t id, uint16_t key, uint16_t length, void *buffer);
// Never replace an existing record, including on retry after garbage collection.
// Optional created reports write completion independently of verified readback.
bool fds_create_sync(uint16_t id, uint16_t key, uint16_t length, void *buffer, bool *created);
// Validate the candidate before calling fds_ensure_journal and using its contents.
uint32_t fds_read_journal_candidate(uint16_t id, uint16_t key, uint16_t *length, uint8_t *buffer);
bool fds_ensure_journal(uint16_t id, uint16_t key, uint16_t length, uint8_t *bytes);
// Commit or undo only a unique creation with the acknowledged record ID.
bool fds_create_tracked(uint16_t id, uint16_t key, uint16_t length, void *buffer, uint32_t *created_id);
bool fds_check_creation(uint16_t id, uint16_t key, uint32_t created_id, bool commit);
// Refuse duplicate records. Success means the key is confirmed absent, including an already empty key.
bool fds_delete_sync(uint16_t id, uint16_t key);
bool fds_delete_existing(uint16_t id, uint16_t key);
// Recovery only: requires a durable, verified undo record for the target.
bool fds_restore_journaled(uint16_t id, uint16_t key, uint16_t length, uint8_t *bytes);
bool fds_is_exists(uint16_t id, uint16_t key);
void fds_util_init(void);
bool fds_gc_sync(void);
bool fds_wipe(void);

#endif
