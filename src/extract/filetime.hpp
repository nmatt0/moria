// filetime.hpp — convert format-native timestamps to FileTime (Unix epoch).
#pragma once

#include <cstdint>
#include <ctime>
#include <optional>

#include "extract/safepath.hpp"

namespace ft {

// MS-DOS date/time (zip, FAT, CAB). Stored as local time with no zone, so it is
// read as host-local time, the same way unzip and the Linux FAT driver do.
// Two-second resolution. Returns nullopt for the zero/invalid date.
inline std::optional<FileTime> dos_to_filetime(uint16_t date, uint16_t time) {
    const int day = date & 0x1f, mon = (date >> 5) & 0x0f, year = 1980 + (date >> 9);
    const int sec = (time & 0x1f) * 2, min = (time >> 5) & 0x3f, hour = time >> 11;
    if (day < 1 || mon < 1 || mon > 12 || hour > 23 || min > 59 || sec > 59) return std::nullopt;
    std::tm tm{};
    tm.tm_year = year - 1900;
    tm.tm_mon = mon - 1;
    tm.tm_mday = day;
    tm.tm_hour = hour;
    tm.tm_min = min;
    tm.tm_sec = sec;
    tm.tm_isdst = -1;
    const std::time_t t = std::mktime(&tm);
    if (t == static_cast<std::time_t>(-1)) return std::nullopt;
    return FileTime{static_cast<int64_t>(t), 0};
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
