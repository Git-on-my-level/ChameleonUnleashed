#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
typedef unsigned ret_code_t;
typedef struct { unsigned id; } fds_record_desc_t;
typedef struct { unsigned length_words; } record_header_t;
typedef struct { const record_header_t *p_header; const void *p_data; } fds_flash_record_t;
static const record_header_t header = {2};
static const uint8_t stored[8] = {1,2,3,4,5,6,7,8};
static bool exists = true, open_error, close_error;
static unsigned opens, closes;
static fds_record_desc_t *opened;
#define NRF_SUCCESS 0
#define APP_ERROR_CHECK(error) assert((error) == 0)
#define FDS_ERR_NOT_FOUND 1
#define FDS_ERR_INTERNAL 2
typedef struct { unsigned cursor; } fds_find_token_t;
static bool lookup_error, duplicate;
static ret_code_t fds_record_find(uint16_t id, uint16_t key, fds_record_desc_t *desc, fds_find_token_t *token) {
    if (lookup_error) return FDS_ERR_INTERNAL;
    desc->id = id; return exists && token->cursor++ <= duplicate ? NRF_SUCCESS : FDS_ERR_NOT_FOUND;
}
static ret_code_t fds_record_open(fds_record_desc_t *desc, fds_flash_record_t *record) {
    if (open_error) return 1;
    assert(!opened); opened = desc; opens++;
    *record = (fds_flash_record_t){&header, stored}; return 0;
}
static ret_code_t fds_record_close(fds_record_desc_t *desc) {
    assert(opened == desc); opened = NULL; closes++; return close_error;
}
/* PRODUCTION_READ */
int main(void) {
    uint8_t bytes[8];
    for (unsigned i = 0; i < 100; i++) {
        uint16_t size = sizeof(bytes);
        assert(fds_read_sync(1,2,&size,bytes));
        assert(size == 8 && !memcmp(bytes,stored,8) && !opened);
    }
    assert(opens == 100 && closes == 100);
    uint16_t size = 4; memset(bytes,42,8);
    assert(!fds_read_sync(1,2,&size,bytes) && size == 0 && !opened);
    assert(opens == 101 && closes == 101 && bytes[0] == 42);
    uint32_t hash=fds_hash_sync(1,2,2166136261u);
    assert(hash==fds_hash_bytes(2166136261u,stored,8) && !opened && opens==102 && closes==102);
    assert(fds_record_matches(1,2,5,stored) && !opened);
    assert(!fds_record_matches(1,2,8,bytes) && !opened);
    assert(!fds_record_matches(1,2,4,stored) && !opened);
    exists = false; size = 8;
    assert(!fds_record_matches(1,2,5,stored));
    assert(!fds_read_sync(1,2,&size,bytes) && size == 0 && opens == 105 && closes == 105);
    assert(fds_hash_sync(1,2,2166136261u)!=hash && !opened);
    exists = open_error = true;
    size = sizeof(bytes);
    assert(!fds_read_sync(1,2,&size,bytes) && !size && !opened);
    open_error = false;
    close_error = true;
    size = sizeof(bytes);
    assert(!fds_read_sync(1,2,&size,bytes) && !size && !opened);
    for (unsigned fault = 0; fault < 3; fault++) {
        lookup_error = fault == 0;
        open_error = fault == 1;
        close_error = fault == 2;
        size = sizeof(bytes);
        assert(fds_read_result(1,2,&size,bytes) == FDS_ERR_INTERNAL && !size);
        assert(!fds_hash_sync(1,2,123) && !opened);
        assert(fds_is_exists(1,2));
    }
    close_error = false;
    duplicate = true;
    size = sizeof(bytes);
    assert(fds_read_result(1,2,&size,bytes) == FDS_ERR_INTERNAL && !size);
    assert(!fds_record_matches(1,2,sizeof(stored),stored) && !fds_hash_sync(1,2,123));
    duplicate = false;
    exists = false;
    assert(fds_read_result(1,2,&size,bytes) == FDS_ERR_NOT_FOUND && !fds_is_exists(1,2));
}
