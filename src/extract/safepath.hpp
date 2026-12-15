// safepath.hpp — write files under a root directory without escaping it.
//
// Firmware images are hostile input: a directory entry may be named "..",
// "/etc/passwd", or a symlink that a later entry writes through. Every path
// here is created by walking components from a root fd with openat + O_NOFOLLOW,
// refusing any component that is absolute, "..", or an existing non-directory
// (a planted symlink). This is the tar-extraction hardening, done once.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ft {

// A timestamp read from the source format, as seconds since the Unix epoch
// (UTC) plus nanoseconds. Applied as both atime and mtime of the output entry.
struct FileTime {
    int64_t sec = 0;
    uint32_t nsec = 0;
};

class SafeRoot {
public:
    ~SafeRoot();

    // Open (creating) `dir` as the extraction root. False on failure.
    bool open(const std::string& dir);

    // Create the file at relative `rel` (parents made as needed) and write
    // `data`. Rejects unsafe paths. Returns false on any refusal or IO error.
    // `mtime`, when given, is the entry's timestamp in the source format (see
    // set_time).
    bool write_file(const std::string& rel, const std::vector<uint8_t>& data, uint32_t mode,
                    std::optional<FileTime> mtime = std::nullopt);

    // Create a directory (and parents) at relative `rel`.
    bool make_dir(const std::string& rel, std::optional<FileTime> mtime = std::nullopt);

    // Create a symlink at `rel` pointing at `target` (target stored verbatim,
    // never followed by us — writes go through openat/O_NOFOLLOW).
    bool make_symlink(const std::string& rel, const std::string& target,
                      std::optional<FileTime> mtime = std::nullopt);

    // Record that the entry at `rel` (file, directory or symlink, already
    // created) should carry timestamp `t`. Timestamps are not applied as entries
    // are written: writing into a directory resets its mtime, and the recursive
    // pass reads (and so re-stamps the atime of) produced files. They are queued
    // and applied by apply_times(), deepest path first, once all writes are done.
    void set_time(const std::string& rel, FileTime t);

    // Apply every queued timestamp (symlinks are stamped themselves, never
    // followed). Called by the destructor; safe to call more than once.
    void apply_times();

    const std::string& path() const { return root_path_; }

private:
    // Split rel into sanitized components; false if any is unsafe.
    static bool split(const std::string& rel, std::vector<std::string>& out);
    // Open the directory holding the final component, creating parents. Returns
    // an fd the caller must close, or -1. Sets `leaf` to the final component.
    int open_parent(const std::vector<std::string>& parts, std::string& leaf);

    struct PendingTime {
        std::vector<std::string> parts;
        FileTime t;
    };
    std::vector<PendingTime> pending_times_;

    int root_fd_ = -1;
    std::string root_path_;
};

}  // namespace ft
