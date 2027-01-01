#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#define NRF_SUCCESS 0
#define FDS_ERR_NOT_FOUND 3
#define FDS_ERR_INTERNAL 4
typedef struct { unsigned cursor; } fds_find_token_t;
#define FDS_ERR_NO_SPACE_IN_FLASH 1
#define FDS_ERR_NO_SPACE_IN_QUEUES 2
#define APP_ERROR_CHECK(value) assert((value) == NRF_SUCCESS)
#define CRITICAL_REGION_ENTER() ((void)0)
#define CRITICAL_REGION_EXIT() ((void)0)
#define __NOP() deliver_next()
typedef unsigned ret_code_t;
enum { FDS_EVT_INIT, FDS_EVT_WRITE, FDS_EVT_UPDATE, FDS_EVT_GC, FDS_EVT_DEL_RECORD };
typedef struct {
    unsigned id, result;
    struct { unsigned file_id, record_key, record_id; } write, del;
} fds_evt_t;
typedef struct { unsigned record_id; } fds_record_desc_t;
typedef struct {
    unsigned file_id, key;
    struct { const uint8_t *p_data; unsigned length_words; } data;
} fds_record_t;
/* STATE */
static void fds_evt_handler(const fds_evt_t *event);
ret_code_t __wrap_fds_gc(void);
static bool appears_during_gc, full, gc_error, completion_error, queue_error, exists, delayed_gc;
static const uint8_t *borrowed;
static fds_evt_t pending;
static unsigned completions, collections, sync_steps;
ret_code_t __real_fds_gc(void) {
    if (queue_error) return FDS_ERR_NO_SPACE_IN_QUEUES;
    full = false;
    if (appears_during_gc) exists = true;
    if (!delayed_gc) {
        assert(__wrap_fds_gc() == FDS_ERR_NO_SPACE_IN_QUEUES);
        fds_evt_handler(&(fds_evt_t){.id = FDS_EVT_GC, .result = gc_error});
    }
    return NRF_SUCCESS;
}
static bool fds_find_record(uint16_t id, uint16_t key, fds_record_desc_t *desc) {
    assert(id == 1 && key == 2);
    desc->record_id = 11;
    return exists;
}
static bool residual, find_error, immediate_error;
static ret_code_t fds_record_find(uint16_t id, uint16_t key, fds_record_desc_t *desc, fds_find_token_t *token) {
    if (token->cursor++) return FDS_ERR_NOT_FOUND;
    if (find_error) return 4;
    return fds_find_record(id, key, desc) ? NRF_SUCCESS : FDS_ERR_NOT_FOUND;
}
static ret_code_t queue_write(unsigned event, fds_record_desc_t *desc, const fds_record_t *record) {
    if (full) return FDS_ERR_NO_SPACE_IN_FLASH;
    if (queue_error) return FDS_ERR_NO_SPACE_IN_QUEUES;
    assert(record->data.length_words == 2 && !borrowed);
    borrowed = record->data.p_data;
    desc->record_id = 12;
    pending = (fds_evt_t){.id = event, .result = completion_error,
        .write = {record->file_id, record->key, desc->record_id}};
    return NRF_SUCCESS;
}
static ret_code_t fds_record_write(fds_record_desc_t *desc, const fds_record_t *record) {
    assert(!exists);
    return queue_write(FDS_EVT_WRITE, desc, record);
}
static ret_code_t fds_record_update(fds_record_desc_t *desc, const fds_record_t *record) {
    assert(exists && desc->record_id == 11);
    return queue_write(FDS_EVT_UPDATE, desc, record);
}
static ret_code_t fds_record_delete(fds_record_desc_t *desc) {
    assert(exists && !borrowed);
    if (queue_error) return FDS_ERR_NO_SPACE_IN_QUEUES;
    if (immediate_error) {
        fds_evt_handler(&(fds_evt_t){.id = FDS_EVT_DEL_RECORD, .result = 1, .del = {1,2,desc->record_id}});
        return NRF_SUCCESS;
    }
    pending = (fds_evt_t){.id = FDS_EVT_DEL_RECORD, .result = completion_error, .del = {1,2,desc->record_id}};
    return NRF_SUCCESS;
}
static void deliver_next(void) {
    if (gc_state == GC_SYNC && delayed_gc) {
        assert(!pending.id && __wrap_fds_gc() == FDS_ERR_NO_SPACE_IN_QUEUES);
        if (++sync_steps == 1) {
            fds_evt_handler(&(fds_evt_t){.id = FDS_EVT_WRITE, .write = {1,2,12}});
            return;
        }
        delayed_gc = false;
        fds_evt_handler(&(fds_evt_t){.id = FDS_EVT_GC, .result = gc_error});
        return;
    }
    assert(pending.id);
    if (delayed_gc) {
        // Peer manager queued a collection before the record operation.
        delayed_gc = false;
        collections++;
        fds_evt_handler(&(fds_evt_t){.id = FDS_EVT_GC, .result = gc_error});
        fds_evt_handler(&(fds_evt_t){.id = FDS_EVT_DEL_RECORD, .del = {1,2,99}});
        fds_evt_handler(&(fds_evt_t){.id = FDS_EVT_WRITE, .write = {1,2,11}});
        fds_evt_handler(&(fds_evt_t){.id = FDS_EVT_UPDATE, .write = {1,2,11}});
        return;
    }
    if (borrowed) {
        // The actual flash read occurs after the unrelated GC callback.
        assert(borrowed[0] == 42 && borrowed[7] == 73);
        borrowed = NULL;
    } else if (!completion_error && !residual) {
        exists = false;
    }
    completions++;
    fds_evt_handler(&pending);
    pending.id = 0;
}
static bool fds_record_matches(uint16_t id,uint16_t key,uint16_t length,const uint8_t *bytes) {
    assert(id == 1 && key == 2 && !borrowed && !pending.id && length == 5);
    return bytes[0] == 42;
}
/* FUNCTIONS */
int main(void) {
    uint8_t data[8] = {42,0,0,0,0,0,0,73};
    bool created;
    assert(fds_create_sync(1,2,5,data,&created) && created);
    uint32_t receipt;
    assert(fds_create_tracked(1,2,5,data,&receipt) && receipt == 12);
    exists = true; // a different generation (ID 11) now occupies the key
    assert(!fds_check_creation(1,2,receipt,true) && !fds_check_creation(1,2,receipt,false) && exists);
    assert(!fds_create_tracked(1,2,5,data,&receipt) && !receipt && exists);
    unsigned initial = completions;
    exists = true;
    assert(!fds_create_sync(1,2,5,data,&created) && !created && completions == initial);
    exists = false;
    full = appears_during_gc = true;
    assert(!fds_create_sync(1,2,5,data,&created) && !created && exists && completions == initial);
    appears_during_gc = false;
    for (unsigned update = 0; update < 2; update++) {
        exists = update;
        queue_error = true;
        assert(!fds_gc_sync() && !fds_write_sync(1,2,5,data));
        queue_error = false;
        full = gc_error = true;
        assert(!fds_write_sync(1,2,5,data));
        gc_error = false;
        full = true;
        assert(fds_write_sync(1,2,5,data));
        for (unsigned error = 0; error < 2; error++) {
            unsigned before = completions;
            delayed_gc = true;
            assert(__wrap_fds_gc() == NRF_SUCCESS);
            assert(!fds_gc_sync()); // cannot claim the queued BLE collection
            gc_error = !error;
            completion_error = error;
            assert(fds_write_sync(1,2,5,data) == !error);
            data[0] = 0; // caller is free to reuse the source now
            assert(!borrowed && completions == before + 1 && !fds_operation_info.waiting);
            data[0] = 42;
        }
        completion_error = false;
    }
    for (unsigned error = 0; error < 2; error++) {
        unsigned before = completions;
        exists = delayed_gc = true;
        assert(__wrap_fds_gc() == NRF_SUCCESS);
        completion_error = error;
        assert(fds_delete_sync(1,2) == !error);
        assert(completions == before + 1 && exists == error);
    }
    assert(collections == 6);
    exists = queue_error = true;
    completion_error = false;
    assert(!fds_delete_sync(1,2) && exists && !pending.id && !fds_operation_info.waiting);
    queue_error = false;
    immediate_error = true;
    assert(!fds_delete_sync(1,2) && exists && !fds_operation_info.waiting);
    immediate_error = false;
    residual = true;
    assert(!fds_delete_sync(1,2) && exists && !fds_operation_info.waiting);
    residual = false;
    assert(fds_delete_sync(1,2) && !exists);
    find_error = true;
    assert(!fds_delete_sync(1,2));
    find_error = false;
    assert(fds_delete_sync(1,2));
    for (unsigned error = 0; error < 2; error++) {
        sync_steps = 0;
        delayed_gc = true;
        gc_error = error;
        assert(fds_gc_sync() == !error);
        assert(sync_steps == 2 && gc_state == GC_IDLE);
    }
}
