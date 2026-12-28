/* Run at the root of the Prism checkout after building prism-capi with host. */
#include "prism.h"
/* Keep the checks active in optimized example builds. */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdio.h>
#include <string.h>

static prism_slice_v1 text(const char *s) {
    prism_slice_v1 value = {(const uint8_t *)s, strlen(s)};
    return value;
}
static int has(prism_slice_v1 out, const char *value) {
    size_t n = strlen(value);
    for (size_t i = 0; i + n <= out.len; ++i)
        if (memcmp(out.ptr + i, value, n) == 0) return 1;
    return 0;
}
int main(void) {
    uint8_t input[] = {1,3,0,0,0,10,0xc5,0xcd};
    prism_slice_v1 bytes = {input,sizeof(input)}, out={0};
    prism_session_v1 *s = prism_v1_session_new(NULL);
    assert(s != NULL);
    assert(prism_v1_session_validate(s)==PRISM_ARGUMENT);
    assert(prism_v1_session_bytes(s,PRISM_AUTO,bytes)==PRISM_UNSUPPORTED);
    assert(prism_v1_session_bytes(s,PRISM_MODBUS_RTU,bytes)==PRISM_OK);
    input[5] = 0;
    assert(prism_v1_session_validate(s)==PRISM_OK);
    assert(prism_v1_session_get(s,text("quantity"),&out)==PRISM_OK);
    assert(has(out,"\"value\":10") && has(out,"\"offset\":4"));
    assert(prism_v1_session_locate(s,4,-1,&out)==PRISM_OK);
    assert(has(out,"\"path\":\"quantity\""));
    assert(prism_v1_session_report(s,1,&out)==PRISM_OK);
    assert(has(out,"\"type\":\"check\"") && has(out,"\"type\":\"end\""));
    assert(prism_v1_session_bytes(s,PRISM_MODBUS_RTU,bytes)==PRISM_INVALID);
    assert(prism_v1_session_validate(s)==PRISM_INVALID);
    assert(prism_v1_session_report(s,0,&out)==PRISM_OK);
    assert(has(out,"rtu.crc"));
    assert(prism_v1_session_schema(s,text("samples/frame.prism"),text("samples/frame.rules"),0)==PRISM_OK);
    assert(prism_v1_session_file(s,PRISM_SCHEMA,text("samples/frame.bin"))==PRISM_OK);
    assert(prism_v1_session_validate(s)==PRISM_OK);
    assert(prism_v1_session_report(s,0,&out)==PRISM_OK);
    assert(has(out,"length_ok") && has(out,"\"rule_index\":1"));
    assert(prism_v1_session_locate(s,0,7,&out)==PRISM_OK);
    assert(has(out,"\"path\":\"length\"") && !has(out,"\"path\":\"flags\""));
    assert(prism_v1_session_schema(s,text("@ksy/ipv4"),text(""),0)==PRISM_OK);
    assert(prism_v1_session_file(s,PRISM_SCHEMA,text("samples/ipv4-tcp.bin"))==PRISM_OK);
    assert(prism_v1_session_get(s,text("version"),&out)==PRISM_OK);
    assert(has(out,"\"value\":4"));
    assert(prism_v1_session_file(s,PRISM_AUTO,text("samples/split.png"))==PRISM_OK);
    assert(prism_v1_session_get(s,text("idat"),&out)==PRISM_OK);
    assert(has(out,"\"offset\":60") && has(out,"\"offset\":77"));
    assert(prism_v1_session_get(s,text("missing"),&out)==PRISM_INVALID);
    assert(prism_v1_session_error(s,&out)==PRISM_OK && has(out,"query.missing"));
    assert((prism_v1_formats() & (1u << PRISM_MACH_O)) != 0);
    assert(prism_v1_session_file(s,PRISM_MACH_O,text("samples/arm64.macho"))==PRISM_OK);
    assert(prism_v1_session_get(s,text("header.architecture"),&out)==PRISM_OK);
    assert(has(out,"\"value\":\"arm64\""));
    assert(prism_v1_session_file(s,PRISM_AUTO,text("samples/universal.macho"))==PRISM_OK);
    assert(prism_v1_session_get(s,text("slices[0].header.architecture"),&out)==PRISM_OK);
    assert(has(out,"\"value\":\"x86_64\""));
    assert((prism_v1_formats() & (UINT32_C(1) << PRISM_UIMAGE)) != 0);
    assert(prism_v1_session_file(s,PRISM_UIMAGE,text("samples/firmware.uimg"))==PRISM_OK);
    assert(prism_v1_session_validate(s)==PRISM_OK);
    assert(prism_v1_session_file(s,PRISM_AUTO,text("samples/header64.pe"))==PRISM_OK);
    assert(prism_v1_session_get(s,text("optional.kind"),&out)==PRISM_OK);
    assert(has(out,"\"value\":\"PE32+\""));
    assert(prism_v1_session_file(s,PRISM_AUTO,text("samples/dns.pcapng"))==PRISM_OK);
    assert(prism_v1_session_get(s,text("blocks[2].dns.answers[0].name"),&out)==PRISM_OK);
    assert(has(out,"\"value\":\"example.org\""));
    assert(prism_v1_session_file(s,PRISM_AUTO,text("samples/answer.dns"))==PRISM_UNSUPPORTED);
    assert(prism_v1_session_file(s,PRISM_DNS,text("samples/answer.dns"))==PRISM_OK);
    assert(prism_v1_session_file(s,PRISM_AUTO,text("samples/not-present"))==PRISM_INPUT);
    assert(prism_v1_session_report(s,0,&out)==PRISM_ARGUMENT);
    prism_v1_session_free(s);
    prism_v1_session_free(NULL);
    puts("C v1 host: memory, file, JSON, NDJSON, rules, KSY, locate and errors passed");
    return 0;
}
