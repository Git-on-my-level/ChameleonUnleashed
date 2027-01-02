#include <assert.h>
#include <string.h>
#include "dataframe.h"
#include "data_cmd.h"
static unsigned calls;
static uint16_t commands[64];
static uint8_t followup[12];
static unsigned inject;
static bool block_usb;
static bool disconnect_in_callback;
static bool ready=true, reset_after_ready;
bool usb_cdc_tx_ready(void) {
    if (reset_after_ready) {
        reset_after_ready=false;
        data_frame_invalidate(DATA_SOURCE_USB);
        ready=false;
        return true;
    }
    return ready;
}
static void received(uint16_t command,uint16_t status,uint16_t length,uint8_t *data) {
    assert(calls < sizeof(commands)/sizeof(commands[0]));
    commands[calls] = command;
    assert(status==0 && length==2);
    if (data_frame_source()==DATA_SOURCE_USB) { assert(command==1000 && data[0]==0xaa && data[1]==0xbb); }
    else { assert((command==1033 || command==DATA_CMD_WEB_API) && data[0]==0xcc && data[1]==0xdd); }
    /* A control service pass from inside a callback must never re-enter it. */
    unsigned before = calls;
    data_frame_process_ble_control();
    assert(calls == before);
    if (inject) {
        unsigned count = inject;
        inject = 0;
        uint8_t original[2];
        memcpy(original, data, 2);
        for (unsigned i=0; i<count; i++)
            data_frame_receive_from(data_frame_source(),followup,sizeof(followup));
        data_frame_process_ble_control();
        assert(calls == before && !memcmp(original,data,2));
        assert(data_frame_reply_valid());
    }
    if (block_usb) { ready=false; block_usb=false; }
    if (disconnect_in_callback) {
        uint8_t before[2];memcpy(before,data,2);
        data_frame_disconnect(data_frame_source());
        assert(!data_frame_reply_valid());
        assert(!memcmp(before,data,2));
        disconnect_in_callback=false;
    }
    calls++;
}
static void received_boundary(uint16_t command, uint16_t status, uint16_t length, uint8_t *data) {
    assert(data_frame_source() == DATA_SOURCE_BLE && status == 0);
    assert(command == 1000 && data_frame_reply_valid());
    if (!length) assert(!data);
    else {
        assert(length == 4096 || length == 234);
        for (unsigned i = 0; i < length; i++) assert(data[i] == (uint8_t)i);
    }
    calls++;
}

static void queue_boundaries(void) {
    uint8_t body[4096], empty[10];
    for (unsigned i = 0; i < sizeof(body); i++) body[i] = (uint8_t)i;
    data_frame_tx_t *frame = data_frame_make(1000,0,0,NULL);
    memcpy(empty,frame->buffer,sizeof(empty));
    on_data_frame_complete(received_boundary);
    calls = 0;
    frame = data_frame_make(1000,0,234,body);
    assert(frame->length == 244);
    data_frame_receive_from(DATA_SOURCE_BLE,empty,sizeof(empty));
    data_frame_receive_from(DATA_SOURCE_BLE,frame->buffer,frame->length);
    data_frame_process();
    assert(calls == 2);

    /* A queued prefix may grow to the full wire limit after promotion. */
    frame = data_frame_make(1000,0,sizeof(body),body);
    data_frame_receive_from(DATA_SOURCE_BLE,empty,sizeof(empty));
    data_frame_receive_from(DATA_SOURCE_BLE,frame->buffer,244);
    data_frame_process();
    assert(calls == 3);
    data_frame_receive_from(DATA_SOURCE_BLE,frame->buffer+244,frame->length-244);
    data_frame_process();
    assert(calls == 4);

    /* One byte beyond the retention limit must not leave a partial request. */
    data_frame_receive_from(DATA_SOURCE_BLE,empty,sizeof(empty));
    data_frame_receive_from(DATA_SOURCE_BLE,frame->buffer,245);
    data_frame_process();
    assert(calls == 5 && !data_frame_reply_valid());
    data_frame_receive_from(DATA_SOURCE_BLE,empty,sizeof(empty));
    data_frame_process();
    assert(calls == 6);
}

int main(void) {
    uint8_t usb[12],ble[12];
    data_frame_tx_t *frame=data_frame_make(1000,0,2,(uint8_t[]){0xaa,0xbb});
    assert(frame->length==12); memcpy(usb,frame->buffer,12);
    frame=data_frame_make(1033,0,2,(uint8_t[]){0xcc,0xdd});memcpy(ble,frame->buffer,12);
    assert(usb[0]==0x11 && usb[1]==0xef && usb[2]==3 && usb[3]==0xe8);
    on_data_frame_complete(received);
    data_frame_receive_from(DATA_SOURCE_USB,usb,4);
    data_frame_receive_from(DATA_SOURCE_BLE,ble,7);
    data_frame_receive_from(DATA_SOURCE_USB,usb+4,8);
    data_frame_receive_from(DATA_SOURCE_BLE,ble+7,5);
    data_frame_process();assert(calls==2);
    data_frame_receive_from(DATA_SOURCE_USB,usb,6);data_frame_disconnect(DATA_SOURCE_USB);
    data_frame_receive_from(DATA_SOURCE_BLE,ble,12);data_frame_process();assert(calls==3);
    data_frame_receive_from(DATA_SOURCE_USB,usb,12);data_frame_disconnect(DATA_SOURCE_USB);
    data_frame_process();assert(calls==3);
    usb[8]^=1;data_frame_receive_from(DATA_SOURCE_USB,usb,12);data_frame_process();assert(calls==3);
    usb[8]^=1;data_frame_receive_from(DATA_SOURCE_USB,usb,12);data_frame_process();assert(calls==4);
    disconnect_in_callback=true;
    data_frame_receive_from(DATA_SOURCE_USB,usb,12);data_frame_process();assert(calls==5);
    data_frame_receive_from(DATA_SOURCE_USB,usb,12);data_frame_process();assert(calls==6);
    data_frame_receive_from(DATA_SOURCE_USB,usb,12);reset_after_ready=true;
    data_frame_process();assert(calls==6);
    data_frame_disconnect(DATA_SOURCE_USB);ready=true;data_frame_process();assert(calls==6);
    assert(!data_frame_make(1000,0,4097,usb));
    data_frame_receive_from(DATA_SOURCE_USB,usb,12);
    data_frame_receive_from(DATA_SOURCE_BLE,ble,12);
    data_frame_process_ble_control(); assert(calls==6);
    data_frame_process(); assert(calls==8);
    frame=data_frame_make(DATA_CMD_WEB_API,0,2,(uint8_t[]){0xcc,0xdd});
    memcpy(ble,frame->buffer,12);
    data_frame_receive_from(DATA_SOURCE_USB,usb,12);
    data_frame_receive_from(DATA_SOURCE_BLE,ble,12);
    data_frame_process_ble_control(); assert(calls==9 && data_frame_source()==DATA_SOURCE_BLE);
    data_frame_process(); assert(calls==10 && data_frame_source()==DATA_SOURCE_USB);
    /* One more request received during a callback, or in the same write. */
    memcpy(followup,ble,12);
    frame=data_frame_make(1033,0,2,(uint8_t[]){0xcc,0xdd});
    memcpy(ble,frame->buffer,12);
    inject=1;
    data_frame_receive_from(DATA_SOURCE_BLE,ble,12);data_frame_process();
    assert(calls==12 && commands[10]==1033 && commands[11]==DATA_CMD_WEB_API);
    uint8_t both[24]; memcpy(both,ble,12); memcpy(both+12,followup,12);
    data_frame_receive_from(DATA_SOURCE_BLE,both,sizeof(both));data_frame_process();
    assert(calls==14 && commands[12]==1033 && commands[13]==DATA_CMD_WEB_API);
    /* Never run a legacy request in a web-only service pass. */
    data_frame_receive_from(DATA_SOURCE_BLE,followup,12);
    data_frame_receive_from(DATA_SOURCE_BLE,ble,12);
    data_frame_process_ble_control(); assert(calls==15 && commands[14]==DATA_CMD_WEB_API);
    data_frame_process(); assert(calls==16 && commands[15]==1033);
    /* A queued partial header survives promotion. */
    data_frame_receive_from(DATA_SOURCE_BLE,both,17); data_frame_process();
    assert(calls==17);
    data_frame_receive_from(DATA_SOURCE_BLE,both+17,7); data_frame_process();
    assert(calls==18 && commands[17]==DATA_CMD_WEB_API);
    /* A complete queued frame must not survive a disconnect. */
    inject=1; disconnect_in_callback=true;
    data_frame_receive_from(DATA_SOURCE_BLE,ble,12);data_frame_process();
    assert(calls==19 && !data_frame_reply_valid());
    data_frame_receive_from(DATA_SOURCE_BLE,both,sizeof(both));
    data_frame_disconnect(DATA_SOURCE_BLE);data_frame_process();assert(calls==19);
    /* Excess traffic invalidates the backlog, never the active callback. */
    inject=3;
    data_frame_receive_from(DATA_SOURCE_BLE,ble,12);data_frame_process();
    assert(calls==20 && !data_frame_reply_valid());
    data_frame_receive_from(DATA_SOURCE_BLE,ble,12);data_frame_process();
    assert(calls==21 && data_frame_reply_valid());
    /* CDC feeds the parser one byte at a time and gates dispatch on TX. */
    data_frame_receive(usb,12);
    for (unsigned i=0; i<12; i++) {
        data_frame_receive(usb+i,1);
        assert(data_frame_usb_inside_frame()==(i<11));
    }
    block_usb=true; data_frame_process(); assert(calls==22);
    ready=true; data_frame_process(); assert(calls==23);
    /* Recover a later frame in the same BLE write after an invalid header. */
    both[8]^=1;
    data_frame_receive_from(DATA_SOURCE_BLE,both,sizeof(both)); data_frame_process();
    assert(calls==24 && commands[23]==DATA_CMD_WEB_API);
    queue_boundaries();
    return 0;
}
