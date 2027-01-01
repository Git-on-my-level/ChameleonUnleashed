#pragma once
#include "control.h"

void web_slots_reset(void);
void slot_serial_poll(void);
bool slot_clear_pending(void);
bool slot_factory_store(uint8_t slot, uint8_t sense, uint16_t length, void *bytes);
bool slot_factory_begin(uint8_t slot, uint8_t sense);
bool slot_factory_finish(bool commit);
bool slot_factory_recover(void);
uint8_t slot_retry_clear(uint8_t active);
uint8_t *slot_switch_scratch(size_t *capacity);
uint16_t slot_clear_request(const uint8_t *body, size_t size, uint8_t *vacant, uint16_t *length);
uint16_t slot_restore_request(const uint8_t *body, size_t size, uint8_t output[4], uint16_t *length);
uint16_t slot_snapshot_request(const uint8_t *body, size_t size, uint8_t *output,
    size_t capacity, uint16_t *length);
api_response_t web_slots_request(api_operation_t operation, const uint8_t *body,
    size_t size, uint8_t *output, size_t capacity);
