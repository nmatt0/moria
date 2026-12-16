// filetime.hpp — convert format-native timestamps to FileTime (Unix epoch).
#pragma once

#include <cstdint>
#include <optional>

#include "extract/safepath.hpp"

namespace ft {

// Seconds since the epoch for a UTC civil date/time (proleptic Gregorian), no
// host-zone involvement. Howard Hinnant's days_from_civil.
inline int64_t civil_to_unix(int64_t y, unsigned m, unsigned d, unsigned hh, unsigned mm,
                             unsigned ss) {
    y -= m <= 2;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    const int64_t days = era * 146097 + static_cast<int64_t>(doe) - 719468;
    return days * 86400 + hh * 3600 + mm * 60 + ss;
}

// ISO 9660 7-byte recording date (directory records, Rock Ridge TF short form):
// years since 1900, month, day, hour, minute, second, GMT offset in signed
// 15-minute units. Returns nullopt for an all-zero or out-of-range date.
inline std::optional<FileTime> iso9660_short_time(const uint8_t* b) {
    const unsigned mon = b[1], day = b[2], h = b[3], mi = b[4], se = b[5];
    if (mon < 1 || mon > 12 || day < 1 || day > 31 || h > 23 || mi > 59 || se > 60)
        return std::nullopt;
    const int8_t gmtoff = static_cast<int8_t>(b[6]);
    int64_t t = civil_to_unix(1900 + int64_t(b[0]), mon, day, h, mi, se);
    if (gmtoff >= -48 && gmtoff <= 52) t -= int64_t(gmtoff) * 15 * 60;
    return FileTime{t, 0};
}

// ISO 9660 17-byte long form (Rock Ridge TF with LONG_FORM): "YYYYMMDDHHMMSScc"
// ASCII digits (cc = hundredths) + GMT offset byte.
inline std::optional<FileTime> iso9660_long_time(const uint8_t* b) {
    unsigned v[16];
    for (int i = 0; i < 16; ++i) {
        if (b[i] < '0' || b[i] > '9') return std::nullopt;
        v[i] = b[i] - '0';
    }
    const unsigned y = v[0] * 1000 + v[1] * 100 + v[2] * 10 + v[3];
    const unsigned mon = v[4] * 10 + v[5], day = v[6] * 10 + v[7];
    const unsigned h = v[8] * 10 + v[9], mi = v[10] * 10 + v[11], se = v[12] * 10 + v[13];
    const unsigned cs = v[14] * 10 + v[15];
    if (y == 0 || mon < 1 || mon > 12 || day < 1 || day > 31 || h > 23 || mi > 59 || se > 60)
        return std::nullopt;
    const int8_t gmtoff = static_cast<int8_t>(b[16]);
    int64_t t = civil_to_unix(y, mon, day, h, mi, se);
    if (gmtoff >= -48 && gmtoff <= 52) t -= int64_t(gmtoff) * 15 * 60;
    return FileTime{t, cs * 10000000u};
}

// MS-DOS date/time (zip, FAT, CAB, exFAT without a UTC offset). The format
// stores a wall-clock time with no zone, so there is no right answer; moria reads
// it as UTC so the same image extracts to the same mtimes on every host. That
// matches what Linux devices, the Linux FAT driver, gcab and build containers
// write. Media written by Windows or a camera in another zone comes out shifted
// by that zone's offset (unzip/7-zip read it as host-local instead).
// Two-second resolution. Returns nullopt for the zero/invalid date.
inline std::optional<FileTime> dos_to_filetime(uint16_t date, uint16_t time) {
    const unsigned day = date & 0x1f, mon = (date >> 5) & 0x0f;
    const unsigned sec = (time & 0x1f) * 2, min = (time >> 5) & 0x3f, hour = time >> 11;
    if (day < 1 || day > 31 || mon < 1 || mon > 12 || hour > 23 || min > 59 || sec > 59)
        return std::nullopt;
    return FileTime{civil_to_unix(1980 + (date >> 9), mon, day, hour, min, sec), 0};
}

// Windows FILETIME: 100 ns ticks since 1601-01-01 UTC (NTFS, zip NTFS extra).
// Returns nullopt for zero.
inline std::optional<FileTime> windows_to_filetime(uint64_t ticks) {
    if (ticks == 0) return std::nullopt;
    constexpr uint64_t EPOCH_DIFF = 116444736000000000ULL;  // 1601 -> 1970 in ticks
    const int64_t rel = static_cast<int64_t>(ticks - EPOCH_DIFF);  // may be negative
    int64_t sec = rel / 10000000;
    int64_t rem = rel % 10000000;
    if (rem < 0) { rem += 10000000; --sec; }
    return FileTime{sec, static_cast<uint32_t>(rem * 100)};
}

}  // namespace ft
