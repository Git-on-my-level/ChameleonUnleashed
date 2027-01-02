/* Exercise production NUS callbacks with the real transport parser. */
#include <assert.h>
#include <string.h>
#include "dataframe.h"
#include "app_util_platform.h"

#define NRF_SUCCESS 0
#define NRF_ERROR_INVALID_STATE 1
#define NRF_ERROR_NOT_FOUND 2
#define NRF_ERROR_BUSY 3
#define NRF_ERROR_RESOURCES 4
#define BLE_HCI_REMOTE_USER_TERMINATED_CONNECTION 0x13
#define BLE_GATT_ATT_MTU_DEFAULT 23
#define BLE_NUS_EVT_RX_DATA 1
#define API_SOURCE_BLE 1
#define MIN(a,b) ((a)<(b)?(a):(b))
#define APP_TIMER_TICKS(ms) (ms)
#define APP_ERROR_CHECK(e) assert((e)==0)
#define NRF_LOG_INFO(...) ((void)0)
#define NRF_LOG_DEBUG(...) ((void)0)
#define NRF_LOG_HEXDUMP_DEBUG(...) ((void)0)

typedef unsigned ret_code_t;
typedef struct {
    unsigned type;
    uint16_t conn_handle;
    struct { struct { const uint8_t *p_data; uint16_t length; } rx_data; } params;
} ble_nus_evt_t;

static uint16_t m_conn_handle, m_ble_nus_max_data_len;
static bool g_is_ble_connected=true, nus_blocked;
static unsigned m_nus, sends, feeds, ticks, send_error, succeeds_left;
static unsigned disconnects, session_ends, disconnect_result, calls;
static uint16_t reconnect;
static uint8_t response[4096];
static ble_nus_evt_t request;

static void nus_connected(uint16_t connection);
static void nus_data_handler(ble_nus_evt_t *event);
static unsigned app_timer_cnt_get(void) {return ticks++;}
static unsigned app_timer_cnt_diff_compute(unsigned now,unsigned then) {return now-then;}
static void bsp_wdt_feed(void) {feeds++;}
bool usb_cdc_tx_ready(void) {return true;}
static void web_session_disconnect(unsigned source) {
    assert(source==API_SOURCE_BLE);
    session_ends++;
}
static ret_code_t sd_ble_gap_disconnect(uint16_t connection, uint8_t reason) {
    assert(connection==7 && reason==BLE_HCI_REMOTE_USER_TERMINATED_CONNECTION);
    assert(nus_blocked && !data_frame_reply_valid() && session_ends==disconnects+1);
    disconnects++;
    /* Even a request racing the GAP call must be ignored. No disconnect
     * event is delivered, regardless of the return code. */
    nus_data_handler(&request);
    return disconnect_result;
}
static ret_code_t ble_nus_data_send(void *nus,uint8_t *data,uint16_t *size,uint16_t connection) {
    (void)nus; (void)data;
    assert(connection==7 && *size<=20);
    sends++;
    if (succeeds_left) {
        succeeds_left--;
        if (reconnect) {
            data_frame_disconnect(DATA_SOURCE_BLE);
            nus_connected(reconnect);
        }
        return NRF_SUCCESS;
    }
    return send_error;
}

/* PRODUCTION_CALLBACKS */

static void reply(uint16_t command,uint16_t status,uint16_t length,uint8_t *data) {
    assert(data_frame_source()==DATA_SOURCE_BLE && data_frame_reply_valid());
    assert(command==1000 && status==0 && length==0 && !data);
    calls++;
    nus_data_response(response,sizeof(response));
}

static void request_reply(void) {
    nus_data_handler(&request);
    data_frame_process();
}

int main(void) {
    data_frame_tx_t *frame=data_frame_make(1000,0,0,NULL);
    request=(ble_nus_evt_t){BLE_NUS_EVT_RX_DATA,7,{{frame->buffer,frame->length}}};
    on_data_frame_complete(reply);
    nus_connected(7);
    const unsigned errors[]={NRF_ERROR_INVALID_STATE,NRF_ERROR_NOT_FOUND,NRF_ERROR_RESOURCES,NRF_ERROR_BUSY};
    for (unsigned i=0; i<4; i++) {
        sends=0; send_error=errors[i];
        request_reply();
        assert(sends>=1 && sends<=251 && calls==i+1 && !disconnects && is_nus_working());
        if (i<2) assert(sends==1);
    }
    sends=feeds=send_error=0;
    request_reply();
    assert(sends==205 && feeds==206 && !disconnects);

    for (unsigned i=0; i<4; i++) {
        const unsigned before=calls;
        disconnect_result=i%2 ? NRF_ERROR_INVALID_STATE : NRF_SUCCESS;
        sends=0; succeeds_left=1; send_error=errors[i];
        nus_data_handler(&request);
        request_reply(); /* Already queued behind the first command. */
        assert(sends>=2 && sends<=252 && disconnects==i+1);
        assert(calls==before+1 && !is_nus_working());
        unsigned attempts=sends;
        send_error=NRF_SUCCESS;
        request_reply();
        nus_data_response(response,sizeof(response));
        assert(!ble_stream_response(response,sizeof(response)));
        assert(calls==before+1 && sends==attempts && disconnects==i+1);
        nus_connected(7);
        request_reply();
        assert(calls==before+2 && sends==attempts+205 && is_nus_working());
    }

    /* A switch of peers after the first send must strand the old reply,
     * even when the new connection has exactly the same handle. */
    for (reconnect=7; reconnect<=8; reconnect++) {
        succeeds_left=1; sends=0;
        request_reply();
        assert(sends==1 && disconnects==4 && is_nus_working());
        nus_data_response(response,sizeof(response));
        assert(sends==1);
        nus_connected(7);
    }
    reconnect=0;
    /* Unsolicited stream failures also retire queued work immediately. */
    unsigned before=calls;
    nus_data_handler(&request);
    succeeds_left=1; sends=0; send_error=NRF_ERROR_INVALID_STATE;
    assert(!ble_stream_response(response,sizeof(response)));
    assert(sends==2 && disconnects==5 && !is_nus_working());
    request_reply();
    assert(calls==before && sends==2);
    return 0;
}
