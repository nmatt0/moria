#pragma once
#include "signature.hpp"

namespace ft {
// Validate a VFW firmware container: 16-byte header (8-byte ASCII magic,
// u32 LE payload_size, u32 LE CRC-32 over payload). Checks payload_size
// against available bytes, then verifies the CRC-32 -> verified if it matches.
// If the CRC mismatches, accepts only when the payload spans exactly to EOF
// AND the component is a known class (MCU/BLE/GPS/WFS) -> consistent; otherwise
// rejects (the 3-byte magic alone is too weak to report). Sets arch=arm for MCU.
bool validate_vfw(ValidatorCtx& ctx);
}  // namespace ft
