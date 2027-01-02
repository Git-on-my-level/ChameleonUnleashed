#include <assert.h>
#include <stdlib.h>
#include <string.h>
typedef struct { int rp; } manchester, diphase;
typedef struct { char data[8]; manchester *modem; void *card; }
    indala_codec, idteck_codec, hidprox_codec, jablotron_codec, em410x_codec, wiegand_card_t;
enum { INDALA_DATA_SIZE = 8, IDTECK_DATA_SIZE = 8, jablotron_period = 1,
       em410x_16_period, em410x_32_period, em410x_64_period };
static int budget;
static void *allocate(size_t size) { return budget-- > 0 ? malloc(size) : NULL; }
#define malloc allocate
#define fsk_alloc(rate) allocate(sizeof(manchester))
/* ALLOCATORS */

int main(void) {
    assert(!indala_alloc() && !idteck_alloc() && !wiegand_card_alloc());
    for (int i = 0; i < 2; i++) {
        budget = i; assert(!hidprox_codec_alloc());
        budget = i; assert(!jablotron_alloc());
        budget = i; assert(!em410x_16_alloc());
        budget = i; assert(!em410x_32_alloc());
        budget = i; assert(!em410x_64_alloc());
    }
}
