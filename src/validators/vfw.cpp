// vfw.cpp — VFW firmware container validator.
//
// Layout (all integers little-endian):
//   0x00  bytes[3]  prefix         "VFW"
//   0x03  bytes[3]  component      "MCU" / "BLE" / "GPS" / "WFS"
//   0x06  bytes[2]  variant        device/generation identifier (often ASCII,
//                                  but not always: WFS uses a binary 2nd byte)
//   0x08  u32       payload_size
//   0x0C  u32       crc32          IEEE CRC-32 over payload (bytes 16..16+payload_size)
//   0x10  ...       payload        payload_size bytes of raw firmware
//
// The "VFW" magic is only three bytes, so acceptance is deliberately strict to
// stay false-positive-free (a stray "VFW" in unrelated firmware must not match):
//   - CRC-32 over the payload matches                    -> verified
//   - payload spans exactly to EOF AND component is a
//     known class (CRC mismatch)                         -> consistent
//   - anything else                                      -> rejected
// There is no weaker "structural" tier: on every real image a VFW container both
// spans to EOF and carries a valid CRC, so a bare header match carries no signal
// and only yields false positives (e.g. a "VFW" at offset 1 of unrelated flash).
#include "validators/vfw.hpp"

#include <algorithm>
#include <string>

#include "crc32.hpp"

namespace ft {

namespace {
constexpr size_t kHeader = 16;
constexpr size_t kMagicLen = 8;

std::string ascii_label(const Reader& r, size_t off, size_t len) {
    auto b = r.bytes(off, len);
    if (!b) return "";
    std::string s(reinterpret_cast<const char*>(b->data()), len);
    if (!std::all_of(s.begin(), s.end(),
                     [](unsigned char c) { return c >= 0x20 && c < 0x7f; }))
        return "";
    while (!s.empty() && s.back() == ' ') s.pop_back();
    return s;
}

// Known component classes. Used only to gate the CRC-mismatch "consistent"
// fallback; a valid CRC is accepted regardless, so a future component class with
// a good checksum still identifies.
bool known_component(const std::string& c) {
    return c == "MCU" || c == "BLE" || c == "GPS" || c == "WFS";
}
}  // namespace

bool validate_vfw(ValidatorCtx& ctx) {
    const Reader& r = ctx.reader;
    const size_t base = ctx.offset;

    static constexpr uint8_t kMagic[] = {'V', 'F', 'W'};
    if (!r.matches_at(base, kMagic)) return false;

    auto payload_size = r.at<uint32_t>(base + 8, Endian::Little);
    auto crc_stored = r.at<uint32_t>(base + 12, Endian::Little);
    if (!payload_size || !crc_stored) return false;
    if (*payload_size == 0) return false;

    const size_t avail = r.size() - base;
    if (kHeader > avail || *payload_size > avail - kHeader) return false;

    ctx.out.size = kHeader + *payload_size;
    ctx.out.endian = Endian::Little;

    std::string magic_str = ascii_label(r, base, kMagicLen);
    if (!magic_str.empty()) ctx.out.label = magic_str;

    std::string comp = ascii_label(r, base + 3, 3);
    if (comp == "MCU") ctx.out.arch = "arm";

    // The size check above guarantees the payload is readable; a failure here
    // means the file shrank under us, which is not a VFW container.
    auto payload = r.bytes(base + kHeader, *payload_size);
    if (!payload) return false;

    uint32_t crc_actual = crc32_ieee(*payload);
    bool exact_eof = (kHeader + *payload_size == avail);

    if (crc_actual == *crc_stored) {
        ctx.out.set_confidence(Confidence::Verified, "payload CRC-32 verified");
        return true;
    }
    // No CRC match: only accept a container that still looks structurally whole
    // (spans exactly to EOF) and names a known component class. This covers a
    // damaged-but-real update while rejecting a stray 3-byte "VFW" match.
    if (exact_eof && known_component(comp)) {
        ctx.out.set_confidence(Confidence::Consistent,
                               "payload spans file exactly, known component, CRC mismatch");
        return true;
    }
    return false;
}

}  // namespace ft
