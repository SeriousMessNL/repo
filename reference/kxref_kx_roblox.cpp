#include "kx.hpp"

// ─── Globals ──────────────────────────────────────────────────────────────────
kx_offsets_t g_off{};

namespace kx::api {
    int           (*lua_gettop)       (lua_State*)        = nullptr;
    void          (*lua_settop)       (lua_State*, int)   = nullptr;
    void          (*lua_remove)       (lua_State*, int)   = nullptr;
    int           (*lua_type)         (lua_State*, int)   = nullptr;
    const char*   (*lua_typename)     (lua_State*, int)   = nullptr;
    double        (*lua_tonumberx)    (lua_State*, int, int*)   = nullptr;
    long long     (*lua_tointegerx)   (lua_State*, int, int*)   = nullptr;
    int           (*lua_toboolean)    (lua_State*, int)   = nullptr;
    const char*   (*lua_tolstring)    (lua_State*, int, size_t*) = nullptr;
    void*         (*lua_touserdata)   (lua_State*, int)   = nullptr;
    const void*   (*lua_topointer)    (lua_State*, int)   = nullptr;
    lua_State*    (*lua_tothread)     (lua_State*, int)   = nullptr;
    void          (*lua_pushnumber)   (lua_State*, double) = nullptr;
    void          (*lua_pushinteger)  (lua_State*, long long) = nullptr;
    void          (*lua_pushboolean)  (lua_State*, int)   = nullptr;
    void          (*lua_pushnil)      (lua_State*)        = nullptr;
    const char*   (*lua_pushlstring)  (lua_State*, const char*, size_t) = nullptr;
    void          (*lua_pushcclosure) (lua_State*, lua_CFunction, const char*, int) = nullptr;
    void*         (*lua_newuserdata)  (lua_State*, size_t, int) = nullptr;
    void          (*lua_newtable)     (lua_State*)        = nullptr;
    void          (*lua_createtable)  (lua_State*, int, int) = nullptr;
    void          (*lua_pushvalue)    (lua_State*, int)   = nullptr;
    int           (*lua_rawget)       (lua_State*, int)   = nullptr;
    void          (*lua_rawset)       (lua_State*, int)   = nullptr;
    int           (*lua_rawgeti)      (lua_State*, int, int) = nullptr;
    void          (*lua_rawseti)      (lua_State*, int, int) = nullptr;
    int           (*lua_getfield)     (lua_State*, int, const char*) = nullptr;
    void          (*lua_setfield)     (lua_State*, int, const char*) = nullptr;
    int           (*lua_getmetatable) (lua_State*, int)   = nullptr;
    int           (*lua_setmetatable) (lua_State*, int)   = nullptr;
    int           (*lua_next)         (lua_State*, int)   = nullptr;
    int           (*lua_error)        (lua_State*)        = nullptr;
    lua_State*    (*lua_newthread)    (lua_State*)        = nullptr;
    int           (*lua_resume)       (lua_State*, lua_State*, int) = nullptr;
    int           (*lua_status)       (lua_State*)        = nullptr;
    int           (*lua_pcall)        (lua_State*, int, int, int) = nullptr;
    int           (*lua_yield)        (lua_State*, int)           = nullptr;
    int           (*lua_loadbuffer)   (lua_State*, const char*, size_t, const char*) = nullptr;
    int           (*luaL_newmetatable)(lua_State*, const char*) = nullptr;
    void          (*luaL_setfuncs)    (lua_State*, const luaL_Reg*, int) = nullptr;
    int           (*luaL_error)       (lua_State*, const char*, ...) = nullptr;
    const char*   (*luaL_checkstring) (lua_State*, int)   = nullptr;
    double        (*luaL_checknumber) (lua_State*, int)   = nullptr;
    long long     (*luaL_checkinteger)(lua_State*, int)   = nullptr;
    void          (*luaL_checktype)   (lua_State*, int, int) = nullptr;
    int           (*luaL_ref)         (lua_State*, int)   = nullptr;
    void          (*luaL_unref)       (lua_State*, int, int) = nullptr;
}

namespace kx {
    lua_State* g_L    = nullptr;
    int        g_genv = LUA_REGISTRYINDEX; // updated in init()
}

// ─── Sigscan ──────────────────────────────────────────────────────────────────
uintptr_t kx::scan::find(const char* module_name, const char* pat, const char* mask) {
    HMODULE hmod = GetModuleHandleA(module_name);
    if (!hmod) return 0;

    MODULEINFO mi{};
    GetModuleInformation(GetCurrentProcess(), hmod, &mi, sizeof(mi));
    auto base = reinterpret_cast<const uint8_t*>(mi.lpBaseOfDll);
    size_t len = strlen(mask);

    for (size_t i = 0; i + len <= mi.SizeOfImage; ++i) {
        bool ok = true;
        for (size_t j = 0; j < len; ++j) {
            if (mask[j] == 'x' && base[i + j] != static_cast<uint8_t>(pat[j])) {
                ok = false;
                break;
            }
        }
        if (ok) return reinterpret_cast<uintptr_t>(base + i);
    }
    return 0;
}

// Resolve an RVA to an absolute function pointer in RobloxPlayerBeta.dll.
static uintptr_t resolve(uint32_t rva) {
    if (!rva) return 0;
    return reinterpret_cast<uintptr_t>(GetModuleHandleA(OBF("RobloxPlayerBeta.dll").c_str())) + rva;
}

// ─── Pattern table ───────────────────────────────────────────────────────────
// VERIFY every entry with IDA against RobloxPlayerBeta.dll version-2c6fd5e09aaf4cfa.
// pat = raw bytes, mask length must equal pat length, '?' = wildcard byte.
//
// Workflow: open RobloxPlayerBeta.dll in IDA → search for each function by its
// known prologue or cross-reference → copy the first 10–16 bytes as the pattern,
// wildcard any displacement/offset bytes.  Then set g_off.<name> = found - dll_base.

// ─── PLACEHOLDER PATTERNS ────────────────────────────────────────────────────
// Replace each `\x00`-filled pattern with the real byte sequence from IDA.
// Keep patterns short (8–16 bytes); longer patterns break on minor padding changes.
//
// lua_gettop — typically: 48 8B 41 10 48 2B 41 20 48 C1 F8 04 C3
//   (loads top/base from lua_State, computes stack depth, returns)
static const char pat_lua_gettop[]     = "\x48\x8B\x41\x10\x48\x2B\x41\x20\x48\xC1\xF8\x04\xC3";
static const char msk_lua_gettop[]     = "xxxxxxxxxxxxx";

// lua_settop — typically: 48 89 5C 24 08 57 48 83 EC 20 48 8B FA
static const char pat_lua_settop[]     = "\x48\x89\x5C\x24\x08\x57\x48\x83\xEC\x20\x48\x8B\xFA";
static const char msk_lua_settop[]     = "xxxxxxxxxxxxx";

// lua_type — typically: 48 83 EC 28 85 D2 78 .. 48 8B ..
static const char pat_lua_type[]       = "\x48\x83\xEC\x28\x85\xD2\x78\x00\x48\x8B\x00";
static const char msk_lua_type[]       = "xxxxxxx?xxx";

// lua_pushlstring — unique; has string length param
static const char pat_lua_pushlstring[]  = "\x48\x89\x5C\x24\x08\x48\x89\x74\x24\x10\x57\x48\x83\xEC\x20\x49\x8B\xF0";
static const char msk_lua_pushlstring[]  = "xxxxxxxxxxxxxxxxxx";

// lua_pushnumber
static const char pat_lua_pushnumber[] = "\x48\x83\xEC\x28\x48\x8B\x41\x10\xF2\x0F\x11\x00\x48\x83\xC0\x10";
static const char msk_lua_pushnumber[] = "xxxxxxxxxxxxxxxx";

// lua_pushboolean
static const char pat_lua_pushboolean[]= "\x48\x83\xEC\x28\x48\x8B\x41\x10\x85\xD2\x0F\x95\xC0\x0F\xB6\xC0";
static const char msk_lua_pushboolean[]= "xxxxxxxxxxxxxxxx";

// lua_pushnil
static const char pat_lua_pushnil[]    = "\x48\x8B\x41\x10\xC6\x40\x0C\x00\x48\x83\xC0\x10\x48\x89\x41\x10\xC3";
static const char msk_lua_pushnil[]    = "xxxxxxxxxxxxxxxxx";

// lua_newuserdata  (Luau uses tagged variant with extra int param)
static const char pat_lua_newuserdata[]= "\x48\x89\x5C\x24\x10\x48\x89\x74\x24\x18\x57\x48\x83\xEC\x30\x41\x8B\xF8";
static const char msk_lua_newuserdata[]= "xxxxxxxxxxxxxxxxxx";

// lua_newtable
static const char pat_lua_newtable[]   = "\x48\x83\xEC\x28\x33\xD2\x33\xC9\xE8";
static const char msk_lua_newtable[]   = "xxxxxxxxx";

// lua_getfield
static const char pat_lua_getfield[]   = "\x48\x89\x5C\x24\x08\x48\x89\x74\x24\x10\x57\x48\x83\xEC\x20\x48\x8B\xF9\x8B\xF2";
static const char msk_lua_getfield[]   = "xxxxxxxxxxxxxxxxxxxx";

// lua_setfield
static const char pat_lua_setfield[]   = "\x48\x89\x5C\x24\x08\x48\x89\x6C\x24\x10\x48\x89\x74\x24\x18\x57\x48\x83\xEC\x20\x41\x8B\xE8";
static const char msk_lua_setfield[]   = "xxxxxxxxxxxxxxxxxxxxxxx";

// lua_getmetatable — unique: checks __metatable metamethod
static const char pat_lua_getmetatable[]= "\x48\x89\x5C\x24\x08\x57\x48\x83\xEC\x20\x48\x8B\xF9\x8B\xDA\xE8";
static const char msk_lua_getmetatable[]= "xxxxxxxxxxxxxxxx";

// lua_setmetatable
static const char pat_lua_setmetatable[]= "\x48\x89\x5C\x24\x08\x48\x89\x74\x24\x10\x57\x48\x83\xEC\x20\x48\x8B\xF9\xFF\xCA";
static const char msk_lua_setmetatable[]= "xxxxxxxxxxxxxxxxxxxx";

// lua_pcall
static const char pat_lua_pcall[]      = "\x48\x89\x5C\x24\x08\x48\x89\x74\x24\x10\x57\x48\x83\xEC\x20\x41\x8B\xF8\x8B\xDA";
static const char msk_lua_pcall[]      = "xxxxxxxxxxxxxxxxxxxx";

// lua_yield — VERIFY: search for the coroutine suspend routine.
// Typical pattern: saves state to coroutine, sets status=LUA_YIELD, returns to C caller.
static const char pat_lua_yield[]      = "\x48\x89\x5C\x24\x08\x57\x48\x83\xEC\x20\x8B\xDA\x48\x8B\xF9\xE8\x00\x00\x00\x00";
static const char msk_lua_yield[]      = "xxxxxxxxxxxxxxxx????";

// lua_loadbuffer — VERIFY: Luau script compiler entry. Takes (L, buff, size, chunkname).
// Compiles Lua source to bytecode, pushes function or error string.
static const char pat_lua_loadbuffer[] = "\x48\x89\x5C\x24\x08\x48\x89\x6C\x24\x10\x48\x89\x74\x24\x18\x57\x41\x56\x41\x57\x48\x83\xEC\x30";
static const char msk_lua_loadbuffer[] = "xxxxxxxxxxxxxxxxxxxxxxxx";


// lua_error
static const char pat_lua_error[]      = "\x48\x83\xEC\x28\xE8\x00\x00\x00\x00\x33\xC9\xE8";
static const char msk_lua_error[]      = "xxxxx????xxx";

// lua_resume
static const char pat_lua_resume[]     = "\x48\x89\x5C\x24\x08\x48\x89\x74\x24\x10\x48\x89\x7C\x24\x18\x41\x56\x48\x83\xEC\x20\x41\x8B\xF0";
static const char msk_lua_resume[]     = "xxxxxxxxxxxxxxxxxxxxxxxx";

// lua_newthread
static const char pat_lua_newthread[]  = "\x48\x83\xEC\x28\xE8\x00\x00\x00\x00\x48\x85\xC0\x74";
static const char msk_lua_newthread[]  = "xxxxx????xxxx";

// lua_next
static const char pat_lua_next[]       = "\x48\x89\x5C\x24\x08\x57\x48\x83\xEC\x20\x48\x8B\xD9\x8B\xFA\xE8";
static const char msk_lua_next[]       = "xxxxxxxxxxxxxxxx";

// luaL_error
static const char pat_luaL_error[]     = "\x48\x89\x5C\x24\x08\x48\x89\x74\x24\x10\x57\x48\x83\xEC\x60\x48\x8B\xD9";
static const char msk_luaL_error[]     = "xxxxxxxxxxxxxxxxxx";

// luaL_ref  (table ref)
static const char pat_luaL_ref[]       = "\x40\x53\x48\x83\xEC\x20\x8B\xDA\x48\x8B\xC9\xE8\x00\x00\x00\x00\x85\xC0";
static const char msk_luaL_ref[]       = "xxxxxxxxxxxx????xx";

// luaL_unref
static const char pat_luaL_unref[]     = "\x40\x53\x48\x83\xEC\x20\x41\x8B\xC0\x8B\xDA\x48\x8B\xC9";
static const char msk_luaL_unref[]     = "xxxxxxxxxxxxxx";

// fire_click_detector
// VERIFY: scan for the string "ClickDetector" in .rdata and find the XREF in .text
static const char pat_fire_click_det[] = "\x48\x89\x5C\x24\x18\x55\x56\x57\x41\x56\x41\x57\x48\x83\xEC\x60";
static const char msk_fire_click_det[] = "xxxxxxxxxxxxxxxx";

// Scheduler step — VERIFY: function called every task scheduler tick on main thread.
// Typical prologue: push callee-saved regs, sub rsp, call scheduler job list.
// Find via XREF to the TaskScheduler job step string in .rdata, or trace the main loop.
static const char pat_scheduler_step[]  = "\x48\x89\x5C\x24\x08\x48\x89\x74\x24\x10\x57\x48\x83\xEC\x60\x48\x8B\xF9\x48\x8B\xF2";
static const char msk_scheduler_step[]  = "xxxxxxxxxxxxxxxxxxxxx";

// No name strings stored — removes the "lua_gettop" etc. cluster from .rdata.
struct scan_entry { uint32_t* rva; const char* pat; const char* mask; };

static scan_entry s_entries[] = {
    { &g_off.lua_gettop,          pat_lua_gettop,         msk_lua_gettop         },
    { &g_off.lua_settop,          pat_lua_settop,         msk_lua_settop         },
    { &g_off.lua_type,            pat_lua_type,           msk_lua_type           },
    { &g_off.lua_pushlstring,     pat_lua_pushlstring,    msk_lua_pushlstring    },
    { &g_off.lua_pushnumber,      pat_lua_pushnumber,     msk_lua_pushnumber     },
    { &g_off.lua_pushboolean,     pat_lua_pushboolean,    msk_lua_pushboolean    },
    { &g_off.lua_pushnil,         pat_lua_pushnil,        msk_lua_pushnil        },
    { &g_off.lua_newuserdata,     pat_lua_newuserdata,    msk_lua_newuserdata    },
    { &g_off.lua_newtable,        pat_lua_newtable,       msk_lua_newtable       },
    { &g_off.lua_getfield,        pat_lua_getfield,       msk_lua_getfield       },
    { &g_off.lua_setfield,        pat_lua_setfield,       msk_lua_setfield       },
    { &g_off.lua_getmetatable,    pat_lua_getmetatable,   msk_lua_getmetatable   },
    { &g_off.lua_setmetatable,    pat_lua_setmetatable,   msk_lua_setmetatable   },
    { &g_off.lua_pcall,           pat_lua_pcall,          msk_lua_pcall          },
    { &g_off.lua_yield,           pat_lua_yield,          msk_lua_yield          },
    { &g_off.lua_loadbuffer,      pat_lua_loadbuffer,     msk_lua_loadbuffer     },
    { &g_off.lua_error,           pat_lua_error,          msk_lua_error          },
    { &g_off.lua_resume,          pat_lua_resume,         msk_lua_resume         },
    { &g_off.lua_newthread,       pat_lua_newthread,      msk_lua_newthread      },
    { &g_off.lua_next,            pat_lua_next,           msk_lua_next           },
    { &g_off.luaL_error,          pat_luaL_error,         msk_luaL_error         },
    { &g_off.luaL_ref,            pat_luaL_ref,           msk_luaL_ref           },
    { &g_off.luaL_unref,          pat_luaL_unref,         msk_luaL_unref         },
    { &g_off.fire_click_detector, pat_fire_click_det,     msk_fire_click_det     },
    { &g_off.scheduler_step_fn,   pat_scheduler_step,     msk_scheduler_step     },
};

// Assign function pointer from resolved RVA — casts to the right type per entry.
static void bind_api(uintptr_t dll_base) {
#define BIND(name) \
    kx::api::name = reinterpret_cast<decltype(kx::api::name)>(resolve(g_off.name))

    BIND(lua_gettop);
    BIND(lua_settop);
    BIND(lua_type);
    BIND(lua_pushlstring);
    BIND(lua_pushnumber);
    BIND(lua_pushboolean);
    BIND(lua_pushnil);
    BIND(lua_newuserdata);
    BIND(lua_newtable);
    BIND(lua_getfield);
    BIND(lua_setfield);
    BIND(lua_getmetatable);
    BIND(lua_setmetatable);
    BIND(lua_pcall);
    BIND(lua_yield);
    BIND(lua_loadbuffer);
    BIND(lua_error);
    BIND(lua_resume);
    BIND(lua_newthread);
    BIND(lua_next);
    BIND(luaL_error);
    BIND(luaL_ref);
    BIND(luaL_unref);
#undef BIND
}

void kx::scan::init() {
    std::string dll_name = OBF("RobloxPlayerBeta.dll");
    const char* DLL = dll_name.c_str();
    uintptr_t dll_base = reinterpret_cast<uintptr_t>(GetModuleHandleA(DLL));

    for (auto& e : s_entries) {
        uintptr_t va = find(DLL, e.pat, e.mask);
        if (va)
            *e.rva = static_cast<uint32_t>(va - dll_base);
        // silent on miss — null ptrs caught in kx::init()
    }

    // Struct offsets — VERIFY these against the binary.
    // Standard Roblox Luau build, version-2c6fd5e09aaf4cfa:
    g_off.scheduler_data_model   = 0x1A8;  // VERIFY
    g_off.data_model_script_ctx  = 0x138;  // VERIFY
    g_off.signal_conn_head        = 0x10;   // VERIFY
    g_off.table_readonly          = 0x06;   // standard Luau Table::readonly offset
    g_off.vtbl_get_children       = 0x0A;   // VERIFY — vtable slot for GetChildren

    bind_api(dll_base);
}

// ─── Roblox instance helpers ──────────────────────────────────────────────────

static void* get_data_model_internal() {
    // Read TaskScheduler global — the RVA points to a LEA/MOV instruction;
    // we decode the 4-byte relative displacement to get the pointer address.
    // VERIFY: pattern for the instruction that loads the TaskScheduler singleton.
    if (!g_off.task_scheduler_ref) return nullptr;

    uintptr_t instr = resolve(g_off.task_scheduler_ref);
    // Typical form: 48 8B 05 xx xx xx xx   (MOV RAX, [rip+disp])
    int32_t  disp   = *reinterpret_cast<int32_t*>(instr + 3);
    uintptr_t ptr_addr = instr + 7 + disp;  // rip = instr+7 for a 7-byte MOV
    void*    scheduler  = *reinterpret_cast<void**>(ptr_addr);
    if (!scheduler) return nullptr;

    return *reinterpret_cast<void**>(
        reinterpret_cast<uintptr_t>(scheduler) + g_off.scheduler_data_model);
}

static void* get_script_ctx_internal() {
    void* dm = get_data_model_internal();
    if (!dm) return nullptr;
    return *reinterpret_cast<void**>(
        reinterpret_cast<uintptr_t>(dm) + g_off.data_model_script_ctx);
}

// GetChildren via vtable
static void get_children_internal(void* instance, std::vector<void*>& out) {
    if (!instance) return;
    // vtable pointer is at offset 0 of every Roblox Instance
    void** vtbl = *reinterpret_cast<void***>(instance);
    using GetChildrenFn = void* (*)(void* self, void* result_vec);
    // Returns a temporary std::vector<Instance*>-equivalent; layout differs by build.
    // Safe approach: enumerate via the children array stored at a known offset.
    // VERIFY: offset of children count + children pointer within Instance struct.
    static constexpr uint32_t CHILDREN_PTR_OFF   = 0x60; // VERIFY
    static constexpr uint32_t CHILDREN_COUNT_OFF = 0x68; // VERIFY

    void**   child_arr   = *reinterpret_cast<void***>(
        reinterpret_cast<uintptr_t>(instance) + CHILDREN_PTR_OFF);
    uint32_t child_count = *reinterpret_cast<uint32_t*>(
        reinterpret_cast<uintptr_t>(instance) + CHILDREN_COUNT_OFF);

    out.reserve(child_count);
    for (uint32_t i = 0; i < child_count; ++i)
        out.push_back(child_arr[i]);
}

// Push an Instance* as a Lua userdata (wraps the pointer with a kx metatable).
static void push_instance(lua_State* L, void* inst) {
    using namespace kx::api;
    void** ud = static_cast<void**>(lua_newuserdata(L, sizeof(void*), 0));
    *ud = inst;
    { auto mt = OBF("kx_instance"); luaL_newmetatable(L, mt.c_str()); }
    lua_setmetatable(L, -2);
}

// Get the Instance* back from a kx_instance userdata.
static void* check_instance(lua_State* L, int idx) {
    using namespace kx::api;
    // No type-name check — avoids storing "kx_instance" as a comparison string
    luaL_checktype(L, idx, LUA_TUSERDATA);
    return *static_cast<void**>(lua_touserdata(L, idx));
}

// ─── instance group binding implementations ───────────────────────────────────

int kx_get_data_model(lua_State* L) {
    void* dm = get_data_model_internal();
    if (!dm) return kx::api::luaL_error(L, "DataModel unavailable");
    push_instance(L, dm);
    return 1;
}

int kx_get_script_context(lua_State* L) {
    void* sc = get_script_ctx_internal();
    if (!sc) return kx::api::luaL_error(L, "ScriptContext unavailable");
    push_instance(L, sc);
    return 1;
}

int kx_get_instances(lua_State* L) {
    using namespace kx::api;
    void* root = check_instance(L, 1);
    std::vector<void*> children;
    get_children_internal(root, children);

    lua_createtable(L, static_cast<int>(children.size()), 0);
    for (int i = 0; i < static_cast<int>(children.size()); ++i) {
        push_instance(L, children[i]);
        lua_rawseti(L, -2, i + 1);
    }
    return 1;
}

int kx_get_namecall(lua_State* L) {
    uint16_t atom = kx::extra::get_namecall(L);
    kx::api::L_pushnumber(L, static_cast<double>(atom));
    return 1;
}

int kx_fire_click_detector(lua_State* L) {
    using namespace kx::api;
    void* cd = check_instance(L, 1);
    float dist = static_cast<float>(lua_tonumberx(L, 2, nullptr));

    if (!g_off.fire_click_detector)
        return luaL_error(L, "fire_click_detector not resolved");

    using FireFn = void (*)(void* cd, float dist, void* player);
    auto fn = reinterpret_cast<FireFn>(resolve(g_off.fire_click_detector));
    fn(cd, dist, nullptr); // nil player = local player on the C++ side
    return 0;
}

int kx_get_connections(lua_State* L) {
    using namespace kx::api;
    // Expects a signal userdata; we use the raw pointer approach.
    void* sig = check_instance(L, 1);

    // Connection list is a singly-linked list starting at sig+signal_conn_head.
    // Each node: { next*, connection_fn*, enabled_flag }
    // VERIFY layout against version-2c6fd5e09aaf4cfa.
    static constexpr uint32_t NODE_NEXT_OFF = 0x00;
    static constexpr uint32_t NODE_FN_OFF   = 0x08;

    lua_newtable(L);
    int idx = 1;
    void* node = *reinterpret_cast<void**>(
        reinterpret_cast<uintptr_t>(sig) + g_off.signal_conn_head);

    while (node) {
        // Push the connection fn pointer as a lightuserdata
        void* fn = *reinterpret_cast<void**>(
            reinterpret_cast<uintptr_t>(node) + NODE_FN_OFF);
        lua_pushlstring(L, reinterpret_cast<const char*>(&fn), sizeof(fn));
        lua_rawseti(L, -2, idx++);
        node = *reinterpret_cast<void**>(
            reinterpret_cast<uintptr_t>(node) + NODE_NEXT_OFF);
    }
    return 1;
}

// ─── state group ──────────────────────────────────────────────────────────────

int kx_getgenv(lua_State* L) {
    using namespace kx::api;
    lua_rawgeti(L, LUA_REGISTRYINDEX, kx::g_genv);
    return 1;
}

int kx_getreg(lua_State* L) {
    kx::api::lua_pushvalue(L, LUA_REGISTRYINDEX);
    return 1;
}

int kx_get_raw_metatable(lua_State* L) {
    // lua_getmetatable from C bypasses __metatable.
    int has = kx::api::lua_getmetatable(L, 1);
    if (!has) kx::api::lua_pushnil(L);
    return 1;
}

int kx_set_readonly(lua_State* L) {
    using namespace kx::api;
    luaL_checktype(L, 1, LUA_TTABLE);
    bool ro = lua_toboolean(L, 2) != 0;

    const void* tbl_ptr = lua_topointer(L, 1);
    if (!tbl_ptr) return luaL_error(L, "set_readonly: not a table");

    uint8_t* readonly_byte = reinterpret_cast<uint8_t*>(
        const_cast<void*>(tbl_ptr)) + g_off.table_readonly;
    *readonly_byte = ro ? 1 : 0;
    return 0;
}

int kx_is_readonly(lua_State* L) {
    using namespace kx::api;
    luaL_checktype(L, 1, LUA_TTABLE);
    const void* tbl_ptr = lua_topointer(L, 1);
    if (!tbl_ptr) { lua_pushboolean(L, 0); return 1; }

    uint8_t ro = *reinterpret_cast<const uint8_t*>(
        reinterpret_cast<uintptr_t>(tbl_ptr) + g_off.table_readonly);
    lua_pushboolean(L, ro ? 1 : 0);
    return 1;
}
