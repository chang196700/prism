/* Prism 0.3 — stable v1 interface. All structures are passed by pointer, or
 * by value where explicitly shown. Strings and paths are UTF-8 without a
 * trailing NUL. Use the exact v1 layout even when linking a newer library. */
#ifndef PRISM_V1_H
#define PRISM_V1_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#define PRISM_ABI_V1 1u
enum prism_status {
    PRISM_OK=0, PRISM_INTERNAL=1, PRISM_ARGUMENT=2, PRISM_INVALID=3,
    PRISM_INPUT=4, PRISM_UNSUPPORTED=5, PRISM_LIMIT=6,
    PRISM_SCHEMA_ERROR=7, PRISM_OUTPUT=8, PRISM_CANCELLED=9
};
/* PRISM_AUTO requires one matching signature. With the standard catalog,
 * choose bare protocol messages and JSON explicitly, even for valid input. */
enum prism_format {
    PRISM_AUTO=0, PRISM_ELF=1, PRISM_PNG=2, PRISM_IPV4=3, PRISM_TCP=4,
    PRISM_MODBUS_RTU=5, PRISM_JSON=6, PRISM_SCHEMA=7, PRISM_MACH_O=8,
    PRISM_PE=9, PRISM_WASM=10, PRISM_ZIP=11, PRISM_GZIP=12, PRISM_TAR=13,
    PRISM_JPEG=14, PRISM_BMP=15, PRISM_GIF=16, PRISM_WAV=17, PRISM_WEBP=18,
    PRISM_ETHERNET=19, PRISM_ARP=20, PRISM_IPV6=21, PRISM_UDP=22,
    PRISM_ICMP=23, PRISM_ICMPV6=24, PRISM_DNS=25, PRISM_PCAP=26,
    PRISM_PCAPNG=27, PRISM_MODBUS_TCP=28, PRISM_UF2=29, PRISM_DTB=30,
    PRISM_UIMAGE=31
};
enum prism_event_tag {
    PRISM_FIELD=1, PRISM_FINISH=2, PRISM_SEGMENT=3, PRISM_LINK=4,
    PRISM_DIAGNOSTIC=5, PRISM_CHECK=6, PRISM_CANDIDATE=7,
    PRISM_DECODED=8, PRISM_MAPPING=9
};
enum prism_kind {
    PRISM_OBJECT=1, PRISM_ARRAY=2, PRISM_UINT=3, PRISM_INT=4,
    PRISM_FLOAT=5, PRISM_BOOL=6, PRISM_NULL=7, PRISM_TEXT=8, PRISM_BYTES=9,
    PRISM_JSON_STRING=10, PRISM_JSON_NUMBER=11, PRISM_LAZY=12, PRISM_REFERENCE=13
};
enum prism_event_flag {
    PRISM_LSB=1, PRISM_APPROXIMATE=2, PRISM_COMPUTED=4,
    PRISM_LITTLE=8, PRISM_BIG=16, PRISM_INDEX=32, PRISM_JSON_KEY=64,
    PRISM_BYTE_PREFIX=128
};

typedef struct prism_slice_v1 { const uint8_t *ptr; size_t len; } prism_slice_v1;
typedef struct prism_limits_v1 {
    uint32_t max_fields, max_depth, max_diagnostics;
    uint64_t max_steps, max_read;
    size_t max_text, max_decoded;
} prism_limits_v1;
typedef struct prism_event_v1 {
    uint32_t tag, id, parent, kind, flags, bit, width;
    uint64_t offset, length, index, u;
    int64_t i;
    double f;
    prism_slice_v1 name, text, label;
} prism_event_v1;
/* FIELD uses name, kind, flags, and u/i/f/text. Array indices use index.
 * JSON keys use the original quoted token in name and its byte offset in index.
 * JSON numbers and strings are raw tokens in text. Byte fields use offset and length.
 * With PRISM_BYTE_PREFIX, u excludes the terminator and any trailing padding.
 * FINISH replaces an open span. SEGMENT appends a non-contiguous span.
 * LINK uses id -> parent, with relation in name. CHECK uses u=1 for a pass.
 * DIAGNOSTIC uses kind=0/1/2 (info/warning/error), u=status, name=code.
 * CANDIDATE uses kind=1/2/3 (low/medium/high), u=format, text=evidence.
 * All pointers in an event expire on return. Return nonzero to cancel.
 * The callback must not unwind or longjmp through Rust frames. */
typedef int32_t (*prism_callback_v1)(void *user, const prism_event_v1 *event);
uint32_t prism_abi_version(void);
/* Bit UINT32_C(1) << format for each embedded description with a C v1 ID. */
uint32_t prism_v1_formats(void);
int32_t prism_v1_default_limits(prism_limits_v1 *out);
/* No allocation. A null limits pointer means defaults. The input is valid
 * for the entire call and may be null only when len is zero. A null callback
 * performs checks without materializing any output. AUTO never picks between
 * candidates. Nonfatal warnings are communicated through events. */
int32_t prism_v1_parse(uint32_t format, prism_slice_v1 input, const prism_limits_v1 *limits,
                       prism_callback_v1 callback, void *user);

#ifndef PRISM_DIRECT_ONLY
/* Host feature only. Handles are exclusively borrowed by each call. Do not
 * call a handle concurrently. Free exactly once. Inspection retains its own
 * copy of a memory input, or a bounded file reader. No IPC. */
typedef struct prism_session_v1 prism_session_v1;
prism_session_v1 *prism_v1_session_new(const prism_limits_v1 *limits);
void prism_v1_session_free(prism_session_v1 *session);
int32_t prism_v1_session_schema(prism_session_v1 *session, prism_slice_v1 path,
                                prism_slice_v1 optional_rules_path, uint32_t expand_all);
int32_t prism_v1_session_bytes(prism_session_v1 *session, uint32_t format, prism_slice_v1 input);
int32_t prism_v1_session_file(prism_session_v1 *session, uint32_t format, prism_slice_v1 path);
int32_t prism_v1_session_validate(const prism_session_v1 *session);
/* Successful exports return PRISM_OK even for a partial report. The returned
 * slice remains valid until the next non-const call on this handle or free.
 * report includes diagnostics. ndjson=0 for JSON, 1 for NDJSON.
 * get resolves a lazy path on demand. locate uses bit=-1 for the entire byte. */
int32_t prism_v1_session_report(prism_session_v1 *session, uint32_t ndjson, prism_slice_v1 *out);
int32_t prism_v1_session_get(prism_session_v1 *session, prism_slice_v1 path, prism_slice_v1 *out);
int32_t prism_v1_session_locate(prism_session_v1 *session, uint64_t offset, int32_t bit, prism_slice_v1 *out);
int32_t prism_v1_session_error(const prism_session_v1 *session, prism_slice_v1 *out);
#endif
#ifdef __cplusplus
}
#endif
#endif
