// kx_entry.cpp — custom DLL entry point, bypasses _DllMainCRTStartup.
// Called directly by the shellcode with (hinstDLL, DLL_PROCESS_ATTACH, 0).
// Writes a probe file (raw Win32, no CRT) so we can confirm execution,
// then calls _CRT_INIT to initialize the static CRT, then calls the real DllMain.

#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#include <process.h>  // _CRT_INIT declaration

// _CRT_INIT is provided by libcmt.lib (MSVC static CRT)
extern "C" BOOL WINAPI _CRT_INIT(HINSTANCE, DWORD, LPVOID);

// DllMain is defined (C++ linkage) in kx_bindings.cpp
BOOL WINAPI DllMain(HINSTANCE, DWORD, LPVOID);

static volatile LONG g_entry_guard = 0;

extern "C" BOOL WINAPI kx_raw_entry(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        // APC fires on every alertable thread — only let the first one through
        if (InterlockedExchange(&g_entry_guard, 1) != 0) return TRUE;
    }
    // ── raw Win32 probe, no CRT required ─────────────────────────────────────
    if (fdwReason == DLL_PROCESS_ATTACH) {
        char p[MAX_PATH];
        DWORD n = GetTempPathA(MAX_PATH, p);
        static const char fn[] = "kx_probe.txt";
        for (DWORD i = 0; i < sizeof(fn); ++i) p[n + i] = fn[i];
        HANDLE h = CreateFileA(p, GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD w;
            const char msg[] = "kx_raw_entry called\n";
            WriteFile(h, msg, sizeof(msg) - 1, &w, nullptr);
            CloseHandle(h);
        }
    }

    // ── CRT initialization ────────────────────────────────────────────────────
    if (!_CRT_INIT(hinstDLL, fdwReason, lpvReserved)) return FALSE;

    // ── real DllMain ──────────────────────────────────────────────────────────
    return DllMain(hinstDLL, fdwReason, lpvReserved);
}
