#include "dataframe.h"
#include "netdata.h"
#include "usb_main.h"
#include "data_cmd.h"
#include "app_util_platform.h"
#include <stddef.h>
#include <stdatomic.h>
#include <string.h>

#define NRF_LOG_MODULE_NAME data_frame
#include "nrf_log.h"
#include "nrf_log_ctrl.h"
#include "nrf_log_default_backends.h"
NRF_LOG_MODULE_REGISTER();

typedef struct {
    uint16_t position, command, status, length;
    atomic_bool complete;
} frame_state_t;

typedef struct {
    frame_state_t current, pending;
    uint8_t buffer[sizeof(netdata_frame_raw_t)];
    /* Hold one additional request, up to one maximum NUS write, while
     * the current frame belongs to the foreground handler. */
    uint8_t pending_buffer[244];
    atomic_bool processing;
    bool overflow;
} receiver_t;
static receiver_t receivers[DATA_SOURCE_COUNT];
static data_source_t processing_source;
static atomic_uint generations[DATA_SOURCE_COUNT];
static uint32_t processing_generation;
static netdata_frame_raw_t m_netdata_frame_tx_buf;
static data_frame_tx_t m_frame_tx_buf_info = { .buffer = (uint8_t *)&m_netdata_frame_tx_buf };
static data_frame_cbk_t m_frame_process_cbk;

data_source_t data_frame_source(void) { return processing_source; }

uint32_t data_frame_request_generation(void) { return processing_generation; }
uint32_t data_frame_generation(data_source_t source) { return generations[source]; }

bool data_frame_reply_valid(void) {
    return generations[processing_source] == processing_generation;
}

bool data_frame_usb_pending(uint16_t command) {
    receiver_t *rx = &receivers[DATA_SOURCE_USB];
    return (rx->current.complete && rx->current.command == command) ||
           (!rx->overflow && rx->pending.complete && rx->pending.command == command);
}

bool data_frame_usb_inside_frame(void) {
    receiver_t *rx = &receivers[DATA_SOURCE_USB];
    frame_state_t *frame = rx->current.complete ? &rx->pending : &rx->current;
    return frame->position > 0 && !frame->complete;
}

void data_frame_invalidate(data_source_t source) {
    if (source >= DATA_SOURCE_COUNT) return;
    generations[source]++;
}

void data_frame_disconnect(data_source_t source) {
    if (source >= DATA_SOURCE_COUNT) return;
    data_frame_invalidate(source);
    receiver_t *rx = &receivers[source];
    rx->pending = (frame_state_t){0};
    rx->overflow = false;
    if (!rx->processing) rx->current = (frame_state_t){0};
}

static uint8_t compute_lrc(uint8_t *buf, uint16_t bufsize) {
    uint8_t lrc = 0x00;
    for (uint16_t i = 0; i < bufsize; i++) {
        lrc += buf[i];
    }
    return 0x100 - lrc;
}

//
//  !!!!!!!!!!!!!!!!! NRF_LOG_HEXDUMP_INFO() printing long data can cause freezing and needs to be fixed. !!!!!!!!!!!!!!!!!
//  FIXME.
//

/**
 * @brief: create a packet, put the created data packet into the buffer, and wait for the post to set up a non busy state
 * @param cmd: instructionResponse
 * @param status:responseStatus
 * @param length: answerDataLength
 * @param data: answerData
 */
data_frame_tx_t *data_frame_make(uint16_t cmd, uint16_t status, uint16_t data_length, uint8_t *data) {
    if (data_length > 0 && data == NULL) {
        NRF_LOG_ERROR("data_frame_make error, null pointer.");
        return NULL;
    }
    if (data_length > 4096) {
        NRF_LOG_ERROR("data_frame_make error, too much data.");
        return NULL;
    }

    // NRF_LOG_INFO("TX Data frame: cmd = 0x%04x (%i), status = 0x%04x, length = %d%s", cmd, cmd, status, data_length, data_length > 0 ? ", data =" : "");
    // if (data_length > 0) {
    //     NRF_LOG_HEXDUMP_INFO(data, data_length);
    // }

    netdata_frame_postamble_t *tx_post = (netdata_frame_postamble_t *)((uint8_t *)&m_netdata_frame_tx_buf + sizeof(netdata_frame_preamble_t) + data_length);
    // sof
    m_netdata_frame_tx_buf.pre.sof = NETDATA_FRAME_SOF;
    // sof lrc
    m_netdata_frame_tx_buf.pre.lrc1 = compute_lrc((uint8_t *)&m_netdata_frame_tx_buf.pre, offsetof(netdata_frame_preamble_t, lrc1));
    // cmd
    m_netdata_frame_tx_buf.pre.cmd = U16HTONS(cmd);
    // status
    m_netdata_frame_tx_buf.pre.status = U16HTONS(status);
    // data_length
    m_netdata_frame_tx_buf.pre.len = U16HTONS(data_length);
    // head lrc
    m_netdata_frame_tx_buf.pre.lrc2 = compute_lrc((uint8_t *)&m_netdata_frame_tx_buf.pre, offsetof(netdata_frame_preamble_t, lrc2));
    // data
    if (data_length > 0) {
        memcpy(&m_netdata_frame_tx_buf.data, data, data_length);
    }
    // length out.
    m_frame_tx_buf_info.length = (sizeof(netdata_frame_preamble_t) + data_length + sizeof(netdata_frame_postamble_t));
    // data all lrc
    tx_post->lrc3 = compute_lrc((uint8_t *)&m_netdata_frame_tx_buf.data, data_length);
    return (&m_frame_tx_buf_info);
}

/**
 * @brief Package receiving, which is used to receive the sent from the data packet and perform splicing processing
 * @param data: Receive byte array
 * @param length:The length of the receiving byte array
 */
void data_frame_receive(const uint8_t *data, uint16_t length) {
    data_frame_receive_from(DATA_SOURCE_USB, data, length);
}

static void receive_byte(frame_state_t *frame, uint8_t *buffer, uint8_t value) {
    uint16_t offset = frame->position++;
    buffer[offset] = value;
    if (offset == offsetof(netdata_frame_preamble_t, sof)) {
        if (value != NETDATA_FRAME_SOF) frame->position = 0;
    } else if (offset == offsetof(netdata_frame_preamble_t, lrc1)) {
        if (value != compute_lrc(buffer, offset)) {
            /* This byte could itself start the next frame. */
            frame->position = value == NETDATA_FRAME_SOF ? 1 : 0;
        }
    } else if (offset == offsetof(netdata_frame_preamble_t, lrc2)) {
        netdata_frame_preamble_t header;
        memcpy(&header, buffer, sizeof(header));
        frame->length = U16NTOHS(header.len);
        if (value != compute_lrc(buffer, offset) || frame->length > NETDATA_MAX_DATA_LENGTH) {
            frame->position = 0;
            return;
        }
        frame->command = U16NTOHS(header.cmd);
        frame->status = U16NTOHS(header.status);
    } else if (offset == sizeof(netdata_frame_preamble_t) + frame->length) {
        if (value == compute_lrc(buffer + sizeof(netdata_frame_preamble_t), frame->length))
            frame->complete = true;
        else
            frame->position = 0;
    }
}

void data_frame_receive_from(data_source_t source, const uint8_t *data, uint16_t length) {
    if (source >= DATA_SOURCE_COUNT || (!data && length)) return;
    receiver_t *rx = &receivers[source];
    for (uint16_t i = 0; i < length; i++) {
        if (!rx->current.complete) {
            receive_byte(&rx->current, rx->buffer, data[i]);
        } else if (!rx->pending.complete && rx->pending.position < sizeof(rx->pending_buffer)) {
            receive_byte(&rx->pending, rx->pending_buffer, data[i]);
        } else {
            /* Never splice later bytes onto a lost fragment. Finish the
             * active command before invalidating the queued work. */
            rx->overflow = true;
            return;
        }
    }
}

static bool process_source(data_source_t source, bool control_only) {
    receiver_t *rx = &receivers[source];
    if (!rx->current.complete || rx->processing || (source == DATA_SOURCE_USB && !usb_cdc_tx_ready()))
        return false;

    /* BLE delivery and disconnect run in interrupt context. Claim the frame
     * and its generation together, but never run a handler with IRQs masked. */
    bool claimed = false;
    CRITICAL_REGION_ENTER();
    if (rx->current.complete && (!control_only || rx->current.command == DATA_CMD_WEB_API) &&
        (source != DATA_SOURCE_USB || usb_cdc_tx_ready())) {
        rx->processing = true;
        processing_source = source;
        processing_generation = generations[source];
        claimed = true;
    }
    CRITICAL_REGION_EXIT();
    if (!claimed) return false;

    if (m_frame_process_cbk) {
        m_frame_process_cbk(rx->current.command, rx->current.status, rx->current.length,
            rx->current.length ? rx->buffer + sizeof(netdata_frame_preamble_t) : NULL);
    }

    CRITICAL_REGION_ENTER();
    if (rx->overflow) {
        data_frame_invalidate(source);
        rx->current = (frame_state_t){0};
        rx->overflow = false;
    } else {
        memcpy(rx->buffer, rx->pending_buffer, rx->pending.position);
        rx->current = rx->pending;
    }
    rx->pending = (frame_state_t){0};
    rx->processing = false;
    CRITICAL_REGION_EXIT();
    return true;
}

void data_frame_process(void) {
    for (data_source_t source = DATA_SOURCE_USB; source < DATA_SOURCE_COUNT; source++) {
        /* Drain at most one follow-up per pass so neither source can starve the other. */
        if (process_source(source, false)) process_source(source, false);
    }
}

void data_frame_process_ble_control(void) {
    for (data_source_t source = DATA_SOURCE_USB; source < DATA_SOURCE_COUNT; source++)
        if (receivers[source].processing) return;
    process_source(DATA_SOURCE_BLE, true);
}

/**
 * @brief Package processing registration registration
 */
void on_data_frame_complete(data_frame_cbk_t callback) {
    m_frame_process_cbk = callback;
}
