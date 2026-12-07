#include "kx.hpp"
#include <Psapi.h>
#include <intrin.h>
#include <map>
#include <vector>
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>

// ─────────────────────────────────────────────────────────────────────────────
// Runtime allocator hook scanner.
//
// Strategy: locate global_State in the live heap by looking for
//   global_State.frealloc == g_alloc_va  at [+0x10]
//   global_State.totalbytes              at [+0x20] in 1KB–1GB range
// Then temporarily replace frealloc with our stub, collect call-stack samples
// for each allocation, restore, and write a frequency report to %TEMP%\kx_scan.txt.
//
// Output: for each sample – nsize (allocation size) + up to 6 .byfron return
// addresses read off the raw stack.  Frequency analysis of return addresses
// per depth lets us identify lua_newthread / lua_loadbuffer / etc. by their
// characteristic call patterns and allocation sizes.
// ─────────────────────────────────────────────────────────────────────────────

// Known allocator RVA inside RobloxPlayerBeta.dll (version-f0ea5da9412f4e35).
// Signature: CC 66 66 66 66 66 2E 0F 1F 84 00 00 00 00 00 (INT3 + NOP sled)
static constexpr uint32_t ALLOC_RVA = 0x00CE37D1;

// ─── sample ring buffer ───────────────────────────────────────────────────────
static constexpr int MAX_SAMPLES = 2000;

struct AllocSample {
    uintptr_t nsize;
    uintptr_t ret[6]; // first .byfron-range return addresses found on raw stack
};

static AllocSample        g_samples[MAX_SAMPLES];
static std::atomic<int>   g_scount{0};

// ─── runtime state ───────────────────────────────────────────────────────────
static uintptr_t  g_dll_base     = 0;
static uintptr_t  g_byfron_start = 0;
static uintptr_t  g_byfron_end   = 0;
static uintptr_t  g_alloc_va     = 0;

static uintptr_t* g_frealloc_ptr = nullptr; // points to global_State.frealloc field

using lua_Alloc_t = void* (*)(void* ud, void* ptr, size_t osize, size_t nsize);
static lua_Alloc_t g_orig_alloc  = nullptr;

// ─── stack scanner (called from hook_alloc) ───────────────────────────────────
// Walks the raw stack from the current frame upward, collecting pointer-sized
// values that fall inside the .byfron section.  No frame-pointer unwind needed.
__declspec(noinline) static void collect_stack(uintptr_t* out, int maxd) {
    // _AddressOfReturnAddress() = pointer to this function's own return address.
    // Scanning from there upward reaches hook_alloc's frame, then the Roblox
    // callers.  Non-.byfron words are silently skipped.
    uintptr_t* p = reinterpret_cast<uintptr_t*>(_AddressOfReturnAddress());
    int found = 0;
    __try {
        for (int i = 0; i < 192 && found < maxd; ++i) {
            uintptr_t v = p[i];
            if (v >= g_byfron_start && v < g_byfron_end)
                out[found++] = v;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {}
    while (found < maxd) out[found++] = 0;
}

// ─── allocator hook ──────────────────────────────────────────────────────────
static void* hook_alloc(void* ud, void* ptr, size_t osize, size_t nsize) {
    int idx = g_scount.fetch_add(1, std::memory_order_relaxed);
    if (idx < MAX_SAMPLES) {
        g_samples[idx].nsize = nsize;
        collect_stack(g_samples[idx].ret, 6);
    }
    return g_orig_alloc(ud, ptr, osize, nsize);
}

// ─── global_State locator ─────────────────────────────────────────────────────
// Scans committed RW pages for a qword == g_alloc_va at relative offset +0x10
// (global_State.frealloc).  Returns pointer to that field on success.
static uintptr_t* find_gs_frealloc() {
    MEMORY_BASIC_INFORMATION mbi{};
    uintptr_t addr = 0x10000;

    while (addr < 0x800000000000ULL) {
        if (!VirtualQuery(reinterpret_cast<void*>(addr), &mbi, sizeof(mbi))) {
            addr += 0x10000;
            continue;
        }
        uintptr_t rbase = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        SIZE_T    rsz   = mbi.RegionSize;
        if (!rsz) { addr += 0x10000; continue; }

        bool is_rw_heap = (mbi.State == MEM_COMMIT) &&
                          (mbi.Protect == PAGE_READWRITE) &&
                          (mbi.Type   == MEM_PRIVATE);

        if (is_rw_heap && rsz >= 0x30) {
            // Scan for g_alloc_va at every 8-byte-aligned offset
            __try {
                auto* p     = reinterpret_cast<uintptr_t*>(rbase);
                size_t cnt  = rsz / 8;
                // We need i >= 2 so that [i-2] (strt.hash) and [i-1] (strt.nuse)
                // are within bounds, and [i+2] (totalbytes) is also valid.
                for (size_t i = 2; i + 2 < cnt; ++i) {
                    if (p[i] != g_alloc_va) continue;

                    // global_State base would be at p[i-2]
                    uint64_t tb   = p[i + 2];           // [+0x20] totalbytes
                    uintptr_t hash = p[i - 2];           // [+0x00] strt.hash
                    if (tb < 0x400 || tb > 0x40000000)  continue; // 1KB – 1GB
                    if (hash < 0x10000 || (hash >> 48)) continue; // must look like heap ptr

                    return &p[i]; // pointer to the frealloc field
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER) {}
        }

        addr = rbase + rsz;
    }
    return nullptr;
}

// ─── try to find the allocator if the hardcoded RVA is stale ─────────────────
// Scans .byfron for the INT3+NOP signature and returns the first matching VA.
// Falls back to the hardcoded RVA if nothing is found.
static uintptr_t find_alloc_va_dyn(uintptr_t dll_base,
                                   uintptr_t byfron_start,
                                   uintptr_t byfron_end) {
    uintptr_t hard = dll_base + ALLOC_RVA;

    // Confirm the hardcoded address still looks like the allocator entry
    __try {
        auto* p = reinterpret_cast<uint8_t*>(hard);
        if (p[0] == 0xCC && p[1] == 0x66 && p[2] == 0x66 && p[5] == 0x2E && p[6] == 0x0F)
            return hard;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {}

    // Scan .byfron for the signature (CC 66 66 66 __ 2E 0F 1F)
    __try {
        for (uintptr_t a = byfron_start; a < byfron_end - 20; ++a) {
            auto* q = reinterpret_cast<uint8_t*>(a);
            if (q[0] == 0xCC && q[1] == 0x66 && q[2] == 0x66 && q[3] == 0x66 &&
                q[5] == 0x2E && q[6] == 0x0F && q[7] == 0x1F)
                return a;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {}

    return hard; // last resort
}

// Walk back from a .byfron return address to find the function's CC-padded entry.
// Kept in a separate function (no C++ objects) so __try is legal on MSVC.
static uint32_t walk_to_fn_start(uintptr_t addr) {
    auto* p   = reinterpret_cast<uint8_t*>(addr);
    uint32_t rva = static_cast<uint32_t>(addr - g_dll_base);
    __try {
        for (int i = 1; i <= 1024; ++i) {
            if (*(p - i) == 0xCC) {
                rva = static_cast<uint32_t>((p - i + 1) -
                      reinterpret_cast<uint8_t*>(g_dll_base));
                break;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {}
    return rva;
}

// ─── analysis & report writer ─────────────────────────────────────────────────
static void write_report() {
    char path[MAX_PATH];
    GetTempPathA(MAX_PATH, path);
    strcat_s(path, "kx_scan.txt");

    FILE* f = fopen(path, "w");
    if (!f) return;

    int total = g_scount.load();
    if (total > MAX_SAMPLES) total = MAX_SAMPLES;

    fprintf(f, "=== kx_scan: %d samples | dll_base=0x%016llX | alloc_va=0x%016llX ===\n\n",
            total,
            static_cast<unsigned long long>(g_dll_base),
            static_cast<unsigned long long>(g_alloc_va));

    // Frequency maps: depth d -> (return_va -> count)
    std::map<uintptr_t, int> freq[6];
    for (int i = 0; i < total; ++i) {
        for (int d = 0; d < 6; ++d) {
            if (g_samples[i].ret[d])
                freq[d][g_samples[i].ret[d]]++;
        }
    }

    for (int d = 0; d < 6; ++d) {
        if (freq[d].empty()) continue;
        fprintf(f, "--- depth %d (stack slot %d from collect_stack base) ---\n", d, d);

        std::vector<std::pair<int, uintptr_t>> v;
        for (auto& [a, c] : freq[d]) v.push_back({c, a});
        std::sort(v.begin(), v.end(), [](auto& x, auto& y){ return x.first > y.first; });

        for (auto& [cnt, addr] : v) {
            if (cnt < 3) break;
            uint32_t rva    = static_cast<uint32_t>(addr - g_dll_base);
            uint32_t fn_rva = walk_to_fn_start(addr);
            fprintf(f, "  ret_rva=0x%08X  fn_start~0x%08X  count=%d\n", rva, fn_rva, cnt);
        }
        fprintf(f, "\n");
    }

    // nsize frequency (all samples that have at least one .byfron return)
    std::map<uintptr_t, int> szmap;
    for (int i = 0; i < total; ++i) {
        if (g_samples[i].ret[0])
            szmap[g_samples[i].nsize]++;
    }
    fprintf(f, "--- allocation sizes (samples with >=1 .byfron return) ---\n");
    std::vector<std::pair<int, uintptr_t>> sv;
    for (auto& [sz, c] : szmap) sv.push_back({c, sz});
    std::sort(sv.rbegin(), sv.rend());
    for (auto& [c, sz] : sv)
        fprintf(f, "  size=%llu bytes  count=%d\n",
                static_cast<unsigned long long>(sz), c);

    // Per-size: show the dominant depth-0 caller
    fprintf(f, "\n--- per-size dominant depth-0 caller ---\n");
    std::map<uintptr_t, std::map<uintptr_t, int>> szcallers;
    for (int i = 0; i < total; ++i) {
        if (g_samples[i].ret[0])
            szcallers[g_samples[i].nsize][g_samples[i].ret[0]]++;
    }
    for (auto& [sz, cmap] : szcallers) {
        uintptr_t best = 0; int bcnt = 0;
        for (auto& [a, c] : cmap) if (c > bcnt) { bcnt = c; best = a; }
        if (best && bcnt >= 3) {
            uint32_t rva = static_cast<uint32_t>(best - g_dll_base);
            fprintf(f, "  size=%5llu -> ret_rva=0x%08X  count=%d\n",
                    static_cast<unsigned long long>(sz), rva, bcnt);
        }
    }

    fclose(f);
}

// Write a one-line error to %TEMP%\kx_scan.txt (no captures — safe with SEH)
static void write_stage_error(const char* stage, uintptr_t val) {
    char path[MAX_PATH]; GetTempPathA(MAX_PATH, path);
    strcat_s(path, "kx_scan.txt");
    if (FILE* f = fopen(path, "w")) {
        fprintf(f, "ERROR stage=%s val=0x%016llX\n", stage,
                static_cast<unsigned long long>(val));
        fclose(f);
    }
}

// Scan [base, base+rsz) for the allocator NOP-sled signature. Sets g_alloc_va.
static void scan_region_for_alloc(uintptr_t base, SIZE_T rsz) {
    __try {
        auto* p = reinterpret_cast<uint8_t*>(base);
        for (SIZE_T i = 0; i + 15 < rsz; ++i) {
            if (p[i]   == 0xCC && p[i+1] == 0x66 && p[i+2] == 0x66 &&
                p[i+5] == 0x2E && p[i+6] == 0x0F && p[i+7] == 0x1F) {
                g_alloc_va = base + i;
                return;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {}
}

// ─── worker thread ───────────────────────────────────────────────────────────
static DWORD WINAPI kx_scan_thread(LPVOID) {
    // Let Roblox finish startup before we touch anything
    Sleep(5000);

    // Try GetModuleHandle variants first (fast path)
    HMODULE hmod = GetModuleHandleA("RobloxPlayerBeta.dll");
    if (!hmod) hmod = GetModuleHandleA("RobloxPlayerBeta.exe");
    if (hmod) {
        MODULEINFO mi{};
        if (GetModuleInformation(GetCurrentProcess(), hmod, &mi, sizeof(mi))) {
            g_dll_base     = reinterpret_cast<uintptr_t>(mi.lpBaseOfDll);
            g_byfron_start = g_dll_base + 0x60000;
            g_byfron_end   = g_byfron_start + 0xF00000;
            g_alloc_va = find_alloc_va_dyn(g_dll_base, g_byfron_start, g_byfron_end);
        }
    }

    // If GetModuleHandle failed or alloc not confirmed, scan all executable pages
    if (!g_alloc_va) {
        MEMORY_BASIC_INFORMATION mbi{};
        for (uintptr_t a = 0x10000; a < 0x800000000000ULL && !g_alloc_va; ) {
            if (!VirtualQuery(reinterpret_cast<void*>(a), &mbi, sizeof(mbi))) {
                a += 0x10000; continue;
            }
            SIZE_T rsz = mbi.RegionSize;
            if (!rsz) { a += 0x10000; continue; }
            if (mbi.State  == MEM_COMMIT  && rsz > 0x100000 &&
                (mbi.Protect == PAGE_EXECUTE_READ ||
                 mbi.Protect == PAGE_EXECUTE_READWRITE)) {
                scan_region_for_alloc(reinterpret_cast<uintptr_t>(mbi.BaseAddress), rsz);
            }
            a = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + rsz;
        }
    }

    if (!g_alloc_va) {
        write_stage_error("alloc_not_found", 0);
        return 1;
    }

    // Derive dll_base / byfron range from alloc_va if not already set
    if (!g_dll_base) {
        g_dll_base     = g_alloc_va - ALLOC_RVA;
        g_byfron_start = g_dll_base + 0x60000;
        g_byfron_end   = g_byfron_start + 0xF00000;
    }

    // Locate global_State.frealloc in the heap
    g_frealloc_ptr = find_gs_frealloc();
    if (!g_frealloc_ptr) {
        char path[MAX_PATH]; GetTempPathA(MAX_PATH, path);
        strcat_s(path, "kx_scan.txt");
        if (FILE* f = fopen(path, "w")) {
            fprintf(f, "ERROR: global_State not found (alloc_va=0x%016llX)\n",
                    static_cast<unsigned long long>(g_alloc_va));
            fclose(f);
        }
        return 2;
    }

    // Grab the original allocator and install our hook
    g_orig_alloc   = reinterpret_cast<lua_Alloc_t>(*g_frealloc_ptr);
    *g_frealloc_ptr = reinterpret_cast<uintptr_t>(hook_alloc);

    // Sample for up to 20 seconds or until the buffer is full
    for (int i = 0; i < 200 && g_scount.load() < MAX_SAMPLES; ++i)
        Sleep(100);

    // Restore immediately
    *g_frealloc_ptr = reinterpret_cast<uintptr_t>(g_orig_alloc);

    write_report();
    return 0;
}

// Called from DllMain on DLL_PROCESS_ATTACH
void kx_scan_init() {
    HANDLE t = CreateThread(nullptr, 0, kx_scan_thread, nullptr, 0, nullptr);
    if (t) CloseHandle(t);
}
