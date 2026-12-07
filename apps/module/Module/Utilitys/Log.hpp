#pragma once

#include <atomic>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <windows.h>

#include <managers/logging/logging.h>

// Unified multi-sink logger:
//   - OutputDebugStringA (DbgView / debugger)
//   - ImGui in-app console (log_mgr with per-level colors)
//   - Logs.log next to Module.dll (auto-rotated at 5 MB to Logs.prev.log)
//
// Macros:
//   LOG()                              -> Trace entry "CALL <functionname>"
//   LOGF(source, fmt, ...)             -> Info-level formatted log
//   LOG_TRACE / LOG_DEBUG / LOG_INFO / LOG_WARN / LOG_ERROR / LOG_FATAL
//   LOG_HEX(source, label, ptr, len)   -> Hex + ASCII dump
//   LOG_SCOPE()                        -> RAII Trace enter/exit for current function

#ifndef LOG_ENABLED
#define LOG_ENABLED 1
#endif

enum class LogLevel : uint8_t
{
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
    Fatal = 5,
    Off = 6
};

inline const char *LogLevelToString(LogLevel level)
{
    switch (level)
    {
    case LogLevel::Trace:
        return "TRACE";
    case LogLevel::Debug:
        return "DEBUG";
    case LogLevel::Info:
        return "INFO";
    case LogLevel::Warn:
        return "WARN";
    case LogLevel::Error:
        return "ERROR";
    case LogLevel::Fatal:
        return "FATAL";
    default:
        return "OFF";
    }
}

inline ImU32 LogLevelColor(LogLevel level)
{
    switch (level)
    {
    case LogLevel::Trace:
        return IM_COL32(150, 150, 150, 255);
    case LogLevel::Debug:
        return IM_COL32(100, 200, 255, 255);
    case LogLevel::Info:
        return IM_COL32(220, 240, 220, 255);
    case LogLevel::Warn:
        return IM_COL32(255, 200, 80, 255);
    case LogLevel::Error:
        return IM_COL32(255, 95, 95, 255);
    case LogLevel::Fatal:
        return IM_COL32(255, 45, 85, 255);
    default:
        return IM_COL32(255, 255, 255, 255);
    }
}

namespace LogFile
{
constexpr DWORD kMaxLogBytes = 5u * 1024u * 1024u;

struct State
{
    CRITICAL_SECTION lock;
    HANDLE handle;
    char path[MAX_PATH];
    char prevPath[MAX_PATH];
    bool initialized;
    unsigned pendingWrites;
};

inline std::atomic<uint8_t> &LevelStorage()
{
#ifdef _DEBUG
    static std::atomic<uint8_t> level{static_cast<uint8_t>(LogLevel::Trace)};
#else
    static std::atomic<uint8_t> level{static_cast<uint8_t>(LogLevel::Info)};
#endif
    return level;
}

inline void SetLevel(LogLevel level)
{
    LevelStorage().store(static_cast<uint8_t>(level), std::memory_order_relaxed);
}

inline LogLevel GetLevel()
{
    return static_cast<LogLevel>(LevelStorage().load(std::memory_order_relaxed));
}

inline bool ShouldLog(LogLevel level)
{
    return LOG_ENABLED && static_cast<uint8_t>(level) >= LevelStorage().load(std::memory_order_relaxed) &&
           level != LogLevel::Off;
}

inline State MakeState()
{
    State state{};
    InitializeCriticalSection(&state.lock);
    state.handle = INVALID_HANDLE_VALUE;

    char module_path[MAX_PATH]{};
    HMODULE module = nullptr;

    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<LPCSTR>(&MakeState), &module) &&
        module)
    {
        GetModuleFileNameA(module, module_path, MAX_PATH);
    }

    char *slash = strrchr(module_path, '\\');
    if (slash)
    {
        slash[1] = '\0';
        snprintf(state.path, MAX_PATH, "%sLogs.log", module_path);
        snprintf(state.prevPath, MAX_PATH, "%sLogs.prev.log", module_path);

        state.handle = CreateFileA(state.path, FILE_APPEND_DATA | FILE_READ_ATTRIBUTES,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_ALWAYS,
                                   FILE_ATTRIBUTE_NORMAL, nullptr);

        if (state.handle != INVALID_HANDLE_VALUE)
            SetFilePointer(state.handle, 0, nullptr, FILE_END);
    }

    return state;
}

inline State &Get()
{
    static State state = MakeState();
    return state;
}

inline void RotateIfNeededLocked(State &state)
{
    if (state.handle == INVALID_HANDLE_VALUE || state.path[0] == '\0')
        return;

    LARGE_INTEGER size{};
    if (!GetFileSizeEx(state.handle, &size) || size.QuadPart < static_cast<LONGLONG>(kMaxLogBytes))
        return;

    CloseHandle(state.handle);
    state.handle = INVALID_HANDLE_VALUE;

    MoveFileExA(state.path, state.prevPath, MOVEFILE_REPLACE_EXISTING);

    state.handle = CreateFileA(state.path, FILE_APPEND_DATA | FILE_READ_ATTRIBUTES,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
    state.pendingWrites = 0;
}

inline void Write(const char *text, int length)
{
    if (!text || length <= 0)
        return;

    State &state = Get();
    if (state.handle == INVALID_HANDLE_VALUE)
        return;

    EnterCriticalSection(&state.lock);
    RotateIfNeededLocked(state);
    if (state.handle != INVALID_HANDLE_VALUE)
    {
        DWORD written = 0;
        WriteFile(state.handle, text, static_cast<DWORD>(length), &written, nullptr);
        // Flushing every line costs a disk round trip per log call, which is
        // visible during script bursts and under real-time AV. 64 lines or a
        // rotation is soon enough to survive a crash.
        if (++state.pendingWrites >= 64)
        {
            FlushFileBuffers(state.handle);
            state.pendingWrites = 0;
        }
    }
    LeaveCriticalSection(&state.lock);
}

inline void FormatTimestamp(char *buf, size_t bufSize)
{
    SYSTEMTIME st{};
    GetLocalTime(&st);
    snprintf(buf, bufSize, "%04u-%02u-%02u %02u:%02u:%02u.%03u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute,
             st.wSecond, st.wMilliseconds);
}

inline void Init()
{
    State &state = Get();
    if (state.initialized)
        return;
    state.initialized = true;

    char ts[32]{};
    FormatTimestamp(ts, sizeof(ts));
    char banner[256]{};
    const int len =
        snprintf(banner, sizeof(banner), "\n=== Session Start %s | PID=%lu ===\n", ts, GetCurrentProcessId());
    Write(banner, len);
}

inline const char *Path()
{
    return Get().path;
}

inline void Call(const char *name)
{
    if (!name || !ShouldLog(LogLevel::Trace))
        return;

    char ts[32]{};
    FormatTimestamp(ts, sizeof(ts));
    char line[576]{};
    const int length =
        snprintf(line, sizeof(line), "[%s] [TID:%04lu] [TRACE] CALL %s\n", ts, GetCurrentThreadId(), name);
    Write(line, length);
}

inline void Message(const char *source, const char *text)
{
    if (!text)
        return;

    char ts[32]{};
    FormatTimestamp(ts, sizeof(ts));
    char line[2400]{};
    const int length = snprintf(line, sizeof(line), "[%s] [TID:%04lu] [%s] %s\n", ts, GetCurrentThreadId(),
                                source ? source : "log", text);
    Write(line, length);
}
} // namespace LogFile

inline void Log_Level(LogLevel level, const char *source, const char *fmt, ...)
{
    if (!LogFile::ShouldLog(level))
        return;

    char msg[2048]{};
    va_list args;
    va_start(args, fmt);
    vsnprintf(msg, sizeof(msg), fmt, args);
    va_end(args);

    char ts[32]{};
    LogFile::FormatTimestamp(ts, sizeof(ts));
    const DWORD tid = GetCurrentThreadId();
    const char *lvl = LogLevelToString(level);
    const char *src = source ? source : "log";

    char full[2400]{};
    const int len = snprintf(full, sizeof(full), "[%s] [TID:%04lu] [%s] [%s] %s\n", ts, tid, lvl, src, msg);

    OutputDebugStringA(full);
    log_mgr.add_log(full, LogLevelColor(level));
    LogFile::Write(full, len);
}

inline void Log_Internal(const char *source, const char *fmt, ...)
{
    if (!LogFile::ShouldLog(LogLevel::Info))
        return;

    char msg[2048]{};
    va_list args;
    va_start(args, fmt);
    vsnprintf(msg, sizeof(msg), fmt, args);
    va_end(args);

    Log_Level(LogLevel::Info, source, "%s", msg);
}

inline void Log_Hex(LogLevel level, const char *source, const char *label, const void *data, size_t size)
{
    if (!LogFile::ShouldLog(level) || !data || size == 0)
        return;

    const auto *bytes = static_cast<const uint8_t *>(data);
    const size_t capped = size > 512 ? 512 : size;
    Log_Level(level, source, "%s (%zu bytes%s):", label ? label : "hexdump", size, size > 512 ? ", truncated" : "");

    for (size_t off = 0; off < capped; off += 16)
    {
        char hex[64]{};
        char asc[20]{};
        size_t hpos = 0;
        size_t apos = 0;
        for (size_t i = 0; i < 16; ++i)
        {
            if (off + i < capped)
            {
                const uint8_t b = bytes[off + i];
                hpos += static_cast<size_t>(snprintf(hex + hpos, sizeof(hex) - hpos, "%02X ", b));
                asc[apos++] = (b >= 32 && b < 127) ? static_cast<char>(b) : '.';
            }
            else
            {
                hpos += static_cast<size_t>(snprintf(hex + hpos, sizeof(hex) - hpos, "   "));
            }
        }
        asc[apos] = '\0';
        Log_Level(level, source, "  %04zX: %-48s |%s|", off, hex, asc);
    }
}

struct ScopedLog
{
    const char *func;
    explicit ScopedLog(const char *fn) : func(fn)
    {
        if (LogFile::ShouldLog(LogLevel::Trace))
            Log_Level(LogLevel::Trace, "Scope", "-> %s", func);
    }
    ~ScopedLog()
    {
        if (LogFile::ShouldLog(LogLevel::Trace))
            Log_Level(LogLevel::Trace, "Scope", "<- %s", func);
    }
};

#define LOG() LogFile::Call(__FUNCTION__)
#define LOG_SCOPE() ScopedLog _scoped_log_guard_##__LINE__(__FUNCTION__)
#define LOGF(source, ...) Log_Level(LogLevel::Info, source, __VA_ARGS__)
#define LOG_TRACE(source, ...) Log_Level(LogLevel::Trace, source, __VA_ARGS__)
#define LOG_DEBUG(source, ...) Log_Level(LogLevel::Debug, source, __VA_ARGS__)
#define LOG_INFO(source, ...) Log_Level(LogLevel::Info, source, __VA_ARGS__)
#define LOG_WARN(source, ...) Log_Level(LogLevel::Warn, source, __VA_ARGS__)
#define LOG_ERROR(source, ...) Log_Level(LogLevel::Error, source, __VA_ARGS__)
#define LOG_FATAL(source, ...) Log_Level(LogLevel::Fatal, source, __VA_ARGS__)
#define LOG_HEX(source, label, ptr, len) Log_Hex(LogLevel::Debug, source, label, ptr, len)
