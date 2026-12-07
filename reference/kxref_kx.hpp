#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <string>
#include <array>

// ─── Compile-time string obfuscation ─────────────────────────────────────────
// Encrypts string literals at compile time so they don't land in .rdata.
// Usage: OBF("my string") returns a std::string; decrypt happens on the stack.
template<size_t N, uint8_t Key = 0x5Au>
struct ObfStr {
    std::array<char, N> buf{};
    consteval ObfStr(const char (&s)[N]) {
        for (size_t i = 0; i < N; i++)
            buf[i] = static_cast<char>(s[i] ^ Key);
    }
    std::string str() const {
        std::string r(N - 1, '\0');
        for (size_t i = 0; i < N - 1; i++)
            r[i] = static_cast<char>(buf[i] ^ Key);
        return r;
    }
};
#define OBF(s) ([]() -> std::string { constexpr ObfStr<sizeof(s)> _o(s); return _o.str(); }())

// ─── Inline x64 detour ────────────────────────────────────────────────────────
// 14-byte absolute JMP: FF 25 00 00 00 00 [8-byte VA]
// Does not appear in NtQuerySystemInformation hook enumerations.
namespace kx::detour {
    static constexpr size_t JMP_SIZE = 14;

    inline void write_abs_jmp(uintptr_t from, uintptr_t to) {
        uint8_t jmp[JMP_SIZE] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00, 0,0,0,0,0,0,0,0 };
        memcpy(jmp + 6, &to, 8);
        DWORD old;
        VirtualProtect(reinterpret_cast<void*>(from), JMP_SIZE, PAGE_EXECUTE_READWRITE, &old);
        memcpy(reinterpret_cast<void*>(from), jmp, JMP_SIZE);
        VirtualProtect(reinterpret_cast<void*>(from), JMP_SIZE, old, &old);
    }

    // Install a detour; returns allocated trampoline VA or 0 on failure.
    // Caller owns the trampoline (VirtualFree when done).
    inline uintptr_t install(uintptr_t target, uintptr_t hook) {
        if (!target || !hook) return 0;
        auto* tramp = reinterpret_cast<uint8_t*>(
            VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
        if (!tramp) return 0;
        // Copy original bytes, then JMP back past the patched region
        memcpy(tramp, reinterpret_cast<void*>(target), JMP_SIZE);
        write_abs_jmp(reinterpret_cast<uintptr_t>(tramp) + JMP_SIZE, target + JMP_SIZE);
        // Patch the target
        write_abs_jmp(target, hook);
        return reinterpret_cast<uintptr_t>(tramp);
    }
}

#include <Psapi.h>
#include <d3d11.h>
#include <d2d1.h>
#include <dwrite.h>
#include <dxgi1_2.h>
#include <wrl/client.h>
#include <wincodec.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>
#include <array>
#include <memory>
#include <functional>
#include <mutex>
#include <atomic>
#include <optional>
#include <unordered_map>

using Microsoft::WRL::ComPtr;

// ─── Luau type stubs ─────────────────────────────────────────────────────────
// RobloxPlayerBeta.dll strips all symbols; every lua_* function pointer is
// resolved at startup by kx::scan::init() against version-2c6fd5e09aaf4cfa.

struct lua_State;

using lua_Number   = double;
using lua_Integer  = long long;
using lua_CFunction = int (*)(lua_State*);

struct luaL_Reg { const char* name; lua_CFunction func; };

// Luau type tags
enum : int {
    LUA_TNIL           = 0,
    LUA_TBOOLEAN       = 1,
    LUA_TLIGHTUSERDATA = 2,
    LUA_TNUMBER        = 3,
    LUA_TVECTOR        = 4,
    LUA_TSTRING        = 5,
    LUA_TTABLE         = 6,
    LUA_TFUNCTION      = 7,
    LUA_TUSERDATA      = 8,
    LUA_TTHREAD        = 9,
};

#define LUA_REGISTRYINDEX (-1001000)
#define LUA_GLOBALSINDEX  (-1001001)
#define LUA_MULTRET       (-1)
#define LUA_OK            (0)

// ─── Luau API function pointer table ─────────────────────────────────────────
namespace kx::api {

// Every pointer here is null until kx::scan::init() runs.
// If any pointer remains null after init, kx::init() aborts.

extern int           (*lua_gettop)       (lua_State*);
extern void          (*lua_settop)       (lua_State*, int);
extern void          (*lua_remove)       (lua_State*, int);
extern int           (*lua_type)         (lua_State*, int);
extern const char*   (*lua_typename)     (lua_State*, int);
extern double        (*lua_tonumberx)    (lua_State*, int, int*);
extern long long     (*lua_tointegerx)   (lua_State*, int, int*);
extern int           (*lua_toboolean)    (lua_State*, int);
extern const char*   (*lua_tolstring)    (lua_State*, int, size_t*);
extern void*         (*lua_touserdata)   (lua_State*, int);
extern const void*   (*lua_topointer)    (lua_State*, int);
extern lua_State*    (*lua_tothread)     (lua_State*, int);
extern void          (*lua_pushnumber)   (lua_State*, double);
extern void          (*lua_pushinteger)  (lua_State*, long long);
extern void          (*lua_pushboolean)  (lua_State*, int);
extern void          (*lua_pushnil)      (lua_State*);
extern const char*   (*lua_pushlstring)  (lua_State*, const char*, size_t);
extern void          (*lua_pushcclosure) (lua_State*, lua_CFunction, const char*, int);
extern void*         (*lua_newuserdata)  (lua_State*, size_t, int /*tag*/);
extern void          (*lua_newtable)     (lua_State*);
extern void          (*lua_createtable)  (lua_State*, int, int);
extern void          (*lua_pushvalue)    (lua_State*, int);
extern int           (*lua_rawget)       (lua_State*, int);
extern void          (*lua_rawset)       (lua_State*, int);
extern int           (*lua_rawgeti)      (lua_State*, int, int);
extern void          (*lua_rawseti)      (lua_State*, int, int);
extern int           (*lua_getfield)     (lua_State*, int, const char*);
extern void          (*lua_setfield)     (lua_State*, int, const char*);
extern int           (*lua_getmetatable) (lua_State*, int);
extern int           (*lua_setmetatable) (lua_State*, int);
extern int           (*lua_next)         (lua_State*, int);
extern int           (*lua_error)        (lua_State*);
extern lua_State*    (*lua_newthread)    (lua_State*);
extern int           (*lua_resume)       (lua_State*, lua_State* from, int nargs);
extern int           (*lua_status)       (lua_State*);
extern int           (*lua_pcall)        (lua_State*, int, int, int);
extern int           (*lua_yield)        (lua_State*, int);
extern int           (*lua_loadbuffer)   (lua_State*, const char*, size_t, const char*);
extern int           (*luaL_newmetatable)(lua_State*, const char*);
extern void          (*luaL_setfuncs)    (lua_State*, const luaL_Reg*, int);
extern int           (*luaL_error)       (lua_State*, const char*, ...);
extern const char*   (*luaL_checkstring) (lua_State*, int);
extern double        (*luaL_checknumber) (lua_State*, int);
extern long long     (*luaL_checkinteger)(lua_State*, int);
extern void          (*luaL_checktype)   (lua_State*, int, int);
extern int           (*luaL_ref)         (lua_State*, int);
extern void          (*luaL_unref)       (lua_State*, int, int);

// Convenience inline wrappers so call-sites read cleanly
inline int         L_top(lua_State* L)                           { return lua_gettop(L); }
inline void        L_settop(lua_State* L, int n)                 { lua_settop(L, n); }
inline int         L_type(lua_State* L, int n)                   { return lua_type(L, n); }
inline const char* L_tostring(lua_State* L, int n)               { return lua_tolstring(L, n, nullptr); }
inline double      L_tonumber(lua_State* L, int n)               { return lua_tonumberx(L, n, nullptr); }
inline int         L_toboolean(lua_State* L, int n)              { return lua_toboolean(L, n); }
inline void*       L_touserdata(lua_State* L, int n)             { return lua_touserdata(L, n); }
inline void        L_pushstr(lua_State* L, const char* s)        { lua_pushlstring(L, s, strlen(s)); }
inline void        L_pushstr(lua_State* L, const std::string& s) { lua_pushlstring(L, s.c_str(), s.size()); }
inline void        L_pushnumber(lua_State* L, double n)          { lua_pushnumber(L, n); }
inline void        L_pushbool(lua_State* L, bool b)              { lua_pushboolean(L, b ? 1 : 0); }
inline void        L_pushnil(lua_State* L)                       { lua_pushnil(L); }
inline void        L_newtable(lua_State* L)                      { lua_newtable(L); }
inline void        L_setfield(lua_State* L, int i, const char* k){ lua_setfield(L, i, k); }
inline int         L_getfield(lua_State* L, int i, const char* k){ return lua_getfield(L, i, k); }
inline void        L_pushvalue(lua_State* L, int i)              { lua_pushvalue(L, i); }

} // namespace kx::api

// lua_pop macro — defined after the namespace so it doesn't expand inside declarations
#define lua_pop(L,n) kx::api::lua_settop((L), -(n)-1)

// ─── ExtraSpace layout ───────────────────────────────────────────────────────
// Offsets for RobloxPlayerBeta.dll version-2c6fd5e09aaf4cfa.
// VERIFY each value with IDA before shipping.
namespace kx::extra {
    static constexpr uint32_t IDENTITY  = 0x48; // uint8_t  — thread identity (0–7)
    static constexpr uint32_t NAMECALL  = 0x08; // uint16_t — namecall atom
    static constexpr uint32_t SCRIPT    = 0x00; // void*    — current script instance

    inline uint8_t  get_identity(lua_State* L) {
        return *reinterpret_cast<uint8_t*>(reinterpret_cast<uintptr_t>(L) + IDENTITY);
    }
    inline void set_identity(lua_State* L, uint8_t id) {
        *reinterpret_cast<uint8_t*>(reinterpret_cast<uintptr_t>(L) + IDENTITY) = id;
    }
    inline uint16_t get_namecall(lua_State* L) {
        return *reinterpret_cast<uint16_t*>(reinterpret_cast<uintptr_t>(L) + NAMECALL);
    }
}

// ─── Roblox internal offsets ─────────────────────────────────────────────────
// RVA = relative virtual address within RobloxPlayerBeta.dll.
// Filled by kx::scan::init().  Anything that stays 0 after init is unresolved.
struct kx_offsets_t {
    // Luau API — RVAs within RobloxPlayerBeta.dll
    uint32_t lua_gettop;
    uint32_t lua_settop;
    uint32_t lua_remove;
    uint32_t lua_type;
    uint32_t lua_typename;
    uint32_t lua_tonumberx;
    uint32_t lua_tointegerx;
    uint32_t lua_toboolean;
    uint32_t lua_tolstring;
    uint32_t lua_touserdata;
    uint32_t lua_topointer;
    uint32_t lua_tothread;
    uint32_t lua_pushnumber;
    uint32_t lua_pushinteger;
    uint32_t lua_pushboolean;
    uint32_t lua_pushnil;
    uint32_t lua_pushlstring;
    uint32_t lua_pushcclosure;
    uint32_t lua_newuserdata;
    uint32_t lua_newtable;
    uint32_t lua_createtable;
    uint32_t lua_pushvalue;
    uint32_t lua_rawget;
    uint32_t lua_rawset;
    uint32_t lua_rawgeti;
    uint32_t lua_rawseti;
    uint32_t lua_getfield;
    uint32_t lua_setfield;
    uint32_t lua_getmetatable;
    uint32_t lua_setmetatable;
    uint32_t lua_next;
    uint32_t lua_error;
    uint32_t lua_newthread;
    uint32_t lua_resume;
    uint32_t lua_status;
    uint32_t lua_pcall;
    uint32_t lua_yield;
    uint32_t lua_loadbuffer;
    uint32_t luaL_newmetatable;
    uint32_t luaL_setfuncs;
    uint32_t luaL_error;
    uint32_t luaL_checkstring;
    uint32_t luaL_checknumber;
    uint32_t luaL_checkinteger;
    uint32_t luaL_checktype;
    uint32_t luaL_ref;
    uint32_t luaL_unref;

    // Roblox internals — RVAs
    uint32_t task_scheduler_ref; // LEA/MOV that loads the TaskScheduler* global
    uint32_t get_lua_state;      // fn(ScriptContext*) -> lua_State*
    uint32_t fire_click_detector;// fn(ClickDetector*, float dist, void* player)

    // Roblox internals — detour target
    uint32_t scheduler_step_fn;  // fn called every scheduler tick on main thread

    // Roblox internals — vtable slot indices (0-based)
    uint32_t vtbl_get_children;  // Instance vtable slot for GetChildren

    // Roblox internals — struct offsets (bytes)
    uint32_t scheduler_data_model;    // TaskScheduler -> DataModel*
    uint32_t data_model_script_ctx;   // DataModel    -> ScriptContext*
    uint32_t signal_conn_head;        // RBXScriptSignal -> connection list head
    uint32_t table_readonly;          // Luau Table struct -> readonly flag byte
};

extern kx_offsets_t g_off;

// ─── Sigscan ─────────────────────────────────────────────────────────────────
namespace kx::scan {
    // Pattern scan inside a loaded module.
    // pat: raw byte string, mask: 'x' = match, '?' = wildcard.
    // Returns absolute VA or 0 if not found.
    uintptr_t find(const char* module_name, const char* pat, const char* mask);

    // Resolve every entry in g_off and populate kx::api function pointers.
    // Must be called from DllMain before kx::init().
    void init();
}

// ─── Scheduler integration ───────────────────────────────────────────────────
namespace kx::sched {
    struct PendingResume {
        lua_State* thread;
        std::function<void(lua_State*)> push_results; // runs on main thread before resume
        int        nresults;
    };

    // Thread-safe enqueue from worker threads (HTTP, etc.)
    void enqueue(PendingResume);

    // Called once from kx::init. Installs an inline detour on the scheduler
    // step function — no SetWindowsHookEx, not visible to hook enumeration APIs.
    void install(uintptr_t step_fn_va);

    // Internal: processes resume queue and renders overlay.
    // Runs on Roblox's main thread inside the message hook.
    void tick(lua_State* L);
}

// ─── Drawing ─────────────────────────────────────────────────────────────────
namespace kx::draw {
    struct Color { float r, g, b, a; };
    struct Vec2  { float x, y; };

    enum class ShapeKind : uint8_t {
        Square, Circle, Line, Text, Image, Quad
    };

    struct DrawObject {
        ShapeKind kind;
        bool      visible   = true;
        bool      filled    = false;
        Color     color     = {1,1,1,1};
        float     transparency = 0.f;
        float     thickness    = 1.f;
        int       zindex       = 0;
        bool      valid        = true;

        virtual ~DrawObject() = default;
        virtual void draw(ID2D1RenderTarget* rt, IDWriteFactory* dw) = 0;
    };

    struct DrawSquare : DrawObject {
        Vec2  position;
        Vec2  size;
        void draw(ID2D1RenderTarget*, IDWriteFactory*) override;
    };

    struct DrawCircle : DrawObject {
        Vec2  position; // center
        float radius    = 1.f;
        int   num_sides = 64;
        void draw(ID2D1RenderTarget*, IDWriteFactory*) override;
    };

    struct DrawLine : DrawObject {
        Vec2 from;
        Vec2 to;
        void draw(ID2D1RenderTarget*, IDWriteFactory*) override;
    };

    struct DrawText : DrawObject {
        Vec2        position;
        std::string text;
        float       size       = 13.f;
        std::string font       = "Arial";
        bool        bold       = false;
        bool        italic     = false;
        bool        underline  = false;
        bool        outline    = false;
        Color       outline_color = {0,0,0,1};
        Vec2        bounds     = {};  // out: populated after draw
        void draw(ID2D1RenderTarget*, IDWriteFactory*) override;
    };

    struct DrawImage : DrawObject {
        Vec2  position;
        Vec2  size;
        std::string data;  // raw bytes
        // internal D2D1 bitmap — created lazily on first draw
        ComPtr<ID2D1Bitmap> bitmap;
        void draw(ID2D1RenderTarget*, IDWriteFactory*) override;
    };

    struct DrawQuad : DrawObject {
        Vec2 p1, p2, p3, p4;
        void draw(ID2D1RenderTarget*, IDWriteFactory*) override;
    };

    // Overlay lifetime
    void init(HWND roblox_hwnd);
    void shutdown();

    // Called from sched::tick on main thread
    void present_tick();

    // Called from WM_SIZE handler
    void on_resize(UINT w, UINT h);

    // Object registry
    uintptr_t  add(std::unique_ptr<DrawObject>);
    DrawObject* get(uintptr_t id);
    void        remove(uintptr_t id);
}

// ─── Global state ────────────────────────────────────────────────────────────
namespace kx {
    extern lua_State* g_L;      // executor main thread state
    extern int        g_genv;   // LUA_REGISTRYINDEX ref for the shared global env

    // Final entry point. kx::scan::init() must have run first.
    void init(lua_State* L);
}
