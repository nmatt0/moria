#include "resolve.hpp"

#include <algorithm>

namespace ft {

namespace {

// Deterministic total order: earliest offset first, then strongest, then
// largest, then type name, then endianness. Fully deterministic (no random tiebreak).
bool less(const Finding& a, const Finding& b) {
    if (a.offset != b.offset) return a.offset < b.offset;
    if (a.confidence != b.confidence) return a.confidence > b.confidence;
    if (a.size != b.size) return a.size > b.size;
    if (a.type != b.type) return a.type < b.type;
    return static_cast<int>(a.endian) < static_cast<int>(b.endian);
}

Finding demote(Finding f) {
    f.also_matched.clear();  // don't nest also_matched inside also_matched
    return f;
}

bool can_coalesce(const Finding& run, const Finding& next) {
    constexpr size_t COALESCE_GAP = 512 * 1024;
    const size_t end = run.offset + run.size;
    if (next.offset > end && next.offset - end > COALESCE_GAP) return false;

    // UBIFS nodes can sit between the erase blocks of their enclosing UBI image.
    return run.type == next.type ||
           (run.type == "ubi" && next.type == "ubifs") ||
           (run.type == "ubifs" && next.type == "ubi");
}

}  // namespace

std::vector<Finding> resolve(std::vector<Finding> candidates, size_t file_size,
                             const std::set<std::string>& coalesce_types) {
    std::sort(candidates.begin(), candidates.end(), less);

    // A partition table is authoritative about the medium's layout, so a finding
    // starting exactly on a partition boundary is a real region, not interior
    // noise — even when an earlier finding's self-declared size overruns it
    // (see scan.cpp). Otherwise a stale superblock recording a pre-repartition
    // size demotes every partition it spans to a footnote on itself.
    std::set<size_t> part_starts;
    for (const auto& f : candidates)
        for (const auto& m : f.members)
            if (m.offset != SIZE_MAX) part_starts.insert(m.offset);

    std::vector<Finding> kept;
    size_t owner_end = 0;  // end of the span owned by the current owner
    int owner = -1;        // index in `kept` of the owning region, or -1

    for (auto& f : candidates) {
        // Same offset as the last kept finding -> a weaker competitor.
        if (!kept.empty() && f.offset == kept.back().offset) {
            kept.back().also_matched.push_back(demote(f));
            continue;
        }
        // Starts inside a region already owned by a confident, sized finding.
        f.at_partition_start = part_starts.contains(f.offset);
        if (f.offset < owner_end && !f.at_partition_start) {
            if (owner >= 0) kept[owner].also_matched.push_back(demote(f));
            continue;
        }
        // Keep it.
        kept.push_back(std::move(f));
        const Finding& k = kept.back();
        if (k.confidence >= static_cast<uint8_t>(Confidence::Structural) && k.size > 0) {
            owner_end = k.offset + k.size;
            owner = static_cast<int>(kept.size()) - 1;
        }
    }

    // Size inference: a finding with unknown size runs to the next kept
    // finding, or to EOF. (Overestimates on a false negative; that is the
    // safer error for a map. See phase2-design §7.)
    for (size_t i = 0; i < kept.size(); ++i) {
        if (kept[i].size == 0) {
            size_t next_off = (i + 1 < kept.size()) ? kept[i + 1].offset : file_size;
            if (next_off >= kept[i].offset) kept[i].size = next_off - kept[i].offset;
        }
    }

    if (coalesce_types.empty()) return kept;

    // Keep one run open across small non-coalescing hits (e.g. embedded
    // certificates). A different coalescing family or a partition start
    // ends the run, even if the original type resumes a few bytes later.
    auto boundary = part_starts.begin();
    std::vector<Finding> merged;
    int open = -1;  // index in `merged` of the current open coalesce region
    for (auto& f : kept) {
        if (coalesce_types.count(f.type)) {
            while (boundary != part_starts.end() && *boundary <= f.offset) {
                open = -1;
                ++boundary;
            }
            if (open >= 0 && can_coalesce(merged[open], f)) {
                Finding& m = merged[open];
                size_t end = std::max(m.offset + m.size, f.offset + f.size);
                m.size = end - m.offset;
                m.coalesced_count += 1;
                m.evidence = std::to_string(m.coalesced_count) + " flash regions coalesced";
                // Carry diagnostics from the merged-away finding (dedup by code),
                // so a warning on a later region (e.g. one data-only chunk of a
                // coalesced run) is not lost under the first finding's clean slate.
                for (auto& d : f.diagnostics) {
                    bool seen = false;
                    for (const auto& e : m.diagnostics)
                        if (e.code == d.code) { seen = true; break; }
                    if (!seen) m.diagnostics.push_back(std::move(d));
                }
                continue;
            }
            f.coalesced_count = 1;
            merged.push_back(std::move(f));
            open = static_cast<int>(merged.size()) - 1;
        } else {
            merged.push_back(std::move(f));  // kept in place; does not close the region
        }
    }
    return merged;
}

std::vector<std::pair<size_t, size_t>> container_regions(const std::vector<Finding>& findings,
                                                         size_t gap) {
    // The gap bridges a per-PEB flash grid (UBI PEBs are typically 128-256 KB
    // apart, with the erase-block's own compressed data in between), so a run of
    // small per-PEB findings interleaved with those nodes becomes one region.
    std::vector<std::pair<size_t, size_t>> regions;
    for (const auto& f : findings) {
        if ((f.category == "filesystem" || f.category == "container") && f.size > 0) {
            size_t s = f.offset, e = f.offset + f.size;
            if (!regions.empty() && s <= regions.back().second + gap)
                regions.back().second = std::max(regions.back().second, e);
            else
                regions.push_back({s, e});
        }
    }
    return regions;
}

std::vector<Finding> suppress_interior_findings(std::vector<Finding> findings, bool all,
                                                size_t* dropped) {
    if (dropped) *dropped = 0;
    if (all) return findings;

    // A finding is interior noise if some OTHER filesystem/container finding
    // strictly encloses it: the container's own extractor owns everything inside
    // it (a squashfs/UBIFS's compressed nodes, an android_boot's kernel/ramdisk,
    // and the spurious magic hits that land inside compressed data), so those must
    // not leak out as peer top-level findings or drive redundant/failed
    // extractions. Strict containment (the enclosed extent is a proper subrange)
    // never drops the enclosing container itself. `-A/--all` keeps everything.
    const size_t n = findings.size();
    std::vector<char> drop(n, 0);
    for (size_t i = 0; i < n; ++i) {
        const Finding& g = findings[i];
        // A whole-archive tar (its validator computes the full span) also owns its
        // interior: each member header carries the "ustar" magic, so without this
        // those matches would survive as peers and each re-extract the tail.
        if (!((g.category == "filesystem" || g.category == "container" || g.category == "archive") &&
              g.size > 0))
            continue;
        const size_t gs = g.offset, ge = g.offset + g.size;
        for (size_t j = 0; j < n; ++j) {
            if (j == i || drop[j]) continue;
            const Finding& f = findings[j];
            const size_t fs = f.offset, fe = f.offset + std::max<size_t>(f.size, 1);
            // f is a proper subrange of g (contained, and smaller on at least one side).
            if (fs >= gs && fe <= ge && (fs > gs || fe < ge)) drop[j] = 1;
        }
    }

    std::vector<Finding> out;
    out.reserve(n);
    for (size_t j = 0; j < n; ++j) {
        // A stale extent can enclose an entire partition, not just its start.
        if (drop[j] && !findings[j].at_partition_start) {
            if (dropped) (*dropped)++;
            continue;
        }
        out.push_back(std::move(findings[j]));
    }
    return out;
}

}  // namespace ft
