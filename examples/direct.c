/* Compile this file with only the Modbus reader enabled. */
#define PRISM_DIRECT_ONLY
#include "prism.h"
/* Keep the checks active in optimized example builds. */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdio.h>
#include <string.h>

static int32_t field(void *user, const prism_event_v1 *ev) {
    if (ev->tag == PRISM_FIELD && ev->name.len == 8 &&
        memcmp(ev->name.ptr, "quantity", 8) == 0) {
        assert(ev->kind == PRISM_UINT && ev->offset == 4 && ev->length == 2);
        *(uint64_t *)user = ev->u;
    }
    return 0;
}
static int32_t cancel(void *user, const prism_event_v1 *ev) {
    (void)user;
    (void)ev;
    return 1;
}

int main(void) {
    static const uint8_t request[] = {1,3,0,0,0,10,0xc5,0xcd};
    prism_slice_v1 bytes = {request, sizeof(request)};
    uint64_t quantity = 0;
    assert(prism_abi_version() == PRISM_ABI_V1);
    assert((prism_v1_formats() & (1u << PRISM_MODBUS_RTU)) != 0);
    assert(prism_v1_parse(PRISM_AUTO, bytes, NULL, field, &quantity) == PRISM_UNSUPPORTED);
    assert(prism_v1_parse(PRISM_MODBUS_RTU, bytes, NULL, field, &quantity) == PRISM_OK);
    assert(quantity == 10);
    assert(prism_v1_parse(PRISM_MODBUS_RTU, bytes, NULL, cancel, NULL) == PRISM_CANCELLED);
    prism_limits_v1 limits;
    assert(prism_v1_default_limits(&limits) == PRISM_OK);
    limits.max_fields = 2;
    assert(prism_v1_parse(PRISM_MODBUS_RTU, bytes, &limits, NULL, NULL) == PRISM_LIMIT);
    --bytes.len;
    assert(prism_v1_parse(PRISM_MODBUS_RTU, bytes, NULL, NULL, NULL) == PRISM_INVALID);
    bytes.ptr = NULL;
    assert(prism_v1_parse(PRISM_MODBUS_RTU, bytes, NULL, NULL, NULL) == PRISM_ARGUMENT);
    puts("C v1 direct: quantity=10, cancel, limits, truncation and arguments passed");
    return 0;
}
