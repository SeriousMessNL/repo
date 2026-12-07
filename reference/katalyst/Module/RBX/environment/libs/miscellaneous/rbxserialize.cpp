#include "rbxserialize.hpp"
#include "rbx_property_table.hpp"

#include <Utilitys/Globals.hpp>

#include <Windows.h>

#include <shlobj.h>

#include <algorithm>
#include <cstdio>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace RbxSerialize
{
namespace
{
// ── Binary primitives ───────────────────────────────────────────────────────

void PutU32LE(std::string &out, uint32_t v)
{
    for (int i = 0; i < 4; ++i)
        out.push_back(static_cast<char>((v >> (i * 8)) & 0xff));
}

void PutU32BE(std::string &out, uint32_t v)
{
    for (int i = 3; i >= 0; --i)
        out.push_back(static_cast<char>((v >> (i * 8)) & 0xff));
}

void PutRawF32LE(std::string &out, double value)
{
    float f = static_cast<float>(value);
    uint32_t bits;
    std::memcpy(&bits, &f, sizeof(bits));
    for (int i = 0; i < 4; ++i)
        out.push_back(static_cast<char>((bits >> (i * 8)) & 0xff));
}

uint32_t RobloxFloatBits(double value)
{
    float f = static_cast<float>(value);
    uint32_t bits;
    std::memcpy(&bits, &f, sizeof(bits));
    return (bits << 1) | (bits >> 31);
}

int32_t Transform32(int32_t x)
{
    return static_cast<int32_t>((static_cast<uint32_t>(x) << 1) ^ static_cast<uint32_t>(x >> 31));
}

uint64_t Transform64(int64_t x)
{
    return (static_cast<uint64_t>(x) << 1) ^ static_cast<uint64_t>(x >> 63);
}

// Byte-interleaved big-endian u32 array.
void PutU32Array(std::string &out, const std::vector<uint32_t> &values)
{
    for (int b = 3; b >= 0; --b)
        for (uint32_t v : values)
            out.push_back(static_cast<char>((v >> (b * 8)) & 0xff));
}

void PutI32Array(std::string &out, const std::vector<int64_t> &values)
{
    std::vector<uint32_t> raw;
    raw.reserve(values.size());
    for (int64_t v : values)
        raw.push_back(static_cast<uint32_t>(Transform32(static_cast<int32_t>(v))));
    PutU32Array(out, raw);
}

void PutF32Array(std::string &out, const std::vector<double> &values)
{
    std::vector<uint32_t> raw;
    raw.reserve(values.size());
    for (double v : values)
        raw.push_back(RobloxFloatBits(v));
    PutU32Array(out, raw);
}

void PutU64Array(std::string &out, const std::vector<int64_t> &values)
{
    std::vector<uint64_t> raw;
    raw.reserve(values.size());
    for (int64_t v : values)
        raw.push_back(Transform64(v));
    for (int b = 7; b >= 0; --b)
        for (uint64_t v : raw)
            out.push_back(static_cast<char>((v >> (b * 8)) & 0xff));
}

void PutString(std::string &out, const std::string &s)
{
    PutU32LE(out, static_cast<uint32_t>(s.size()));
    out.append(s);
}

// ── Lua value readers ───────────────────────────────────────────────────────

int AbsIndex(lua_State *L, int idx)
{
    return lua_absindex(L, idx);
}

uintptr_t RawInstanceAt(lua_State *L, int idx)
{
    if (lua_type(L, idx) != LUA_TUSERDATA)
        return 0;
    void *ud = lua_touserdata(L, idx);
    if (!ud)
        return 0;
    uintptr_t raw = 0;
    std::memcpy(&raw, ud, sizeof(raw));
    return raw;
}

bool GetStringField(lua_State *L, int idx, const char *name, std::string &out)
{
    idx = AbsIndex(L, idx);
    lua_getfield(L, idx, name);
    bool ok = false;
    if (lua_type(L, -1) == LUA_TSTRING)
    {
        size_t len = 0;
        const char *s = lua_tolstring(L, -1, &len);
        if (s)
        {
            out.assign(s, len);
            ok = true;
        }
    }
    lua_pop(L, 1);
    return ok;
}

double GetNumField(lua_State *L, int idx, const char *name)
{
    idx = AbsIndex(L, idx);
    lua_getfield(L, idx, name);
    double v = lua_isnumber(L, -1) ? lua_tonumber(L, -1) : 0.0;
    lua_pop(L, 1);
    return v;
}

bool ReadVector2At(lua_State *L, int idx, double out[2])
{
    out[0] = GetNumField(L, idx, "X");
    out[1] = GetNumField(L, idx, "Y");
    return true;
}

bool ReadVector3At(lua_State *L, int idx, double out[3])
{
    out[0] = GetNumField(L, idx, "X");
    out[1] = GetNumField(L, idx, "Y");
    out[2] = GetNumField(L, idx, "Z");
    return true;
}

bool ReadColor3At(lua_State *L, int idx, double out[3])
{
    out[0] = GetNumField(L, idx, "R");
    out[1] = GetNumField(L, idx, "G");
    out[2] = GetNumField(L, idx, "B");
    return true;
}

bool ReadUDimAt(lua_State *L, int idx, double &scale, double &offset)
{
    scale = GetNumField(L, idx, "Scale");
    offset = GetNumField(L, idx, "Offset");
    return true;
}

bool ReadUDim2At(lua_State *L, int idx, double out[4])
{
    idx = AbsIndex(L, idx);
    lua_getfield(L, idx, "X");
    if (lua_type(L, -1) == LUA_TUSERDATA || lua_istable(L, -1))
        ReadUDimAt(L, lua_gettop(L), out[0], out[2]);
    else
    {
        out[0] = 0;
        out[2] = 0;
    }
    lua_pop(L, 1);
    lua_getfield(L, idx, "Y");
    if (lua_type(L, -1) == LUA_TUSERDATA || lua_istable(L, -1))
        ReadUDimAt(L, lua_gettop(L), out[1], out[3]);
    else
    {
        out[1] = 0;
        out[3] = 0;
    }
    lua_pop(L, 1);
    return true;
}

bool ReadCFrameAt(lua_State *L, int idx, double out[12])
{
    idx = AbsIndex(L, idx);
    int top = lua_gettop(L);
    lua_getfield(L, idx, "GetComponents");
    if (lua_isfunction(L, -1))
    {
        lua_pushvalue(L, idx);
        if (lua_pcall(L, 1, 12, 0) == 0)
        {
            for (int i = 0; i < 12; ++i)
                out[i] = lua_tonumber(L, top + 1 + i);
            lua_settop(L, top);
            return true;
        }
    }
    lua_settop(L, top);
    // Fallback: position from X/Y/Z, rotation from the basis vectors.
    out[0] = GetNumField(L, idx, "X");
    out[1] = GetNumField(L, idx, "Y");
    out[2] = GetNumField(L, idx, "Z");
    double right[3], up[3], look[3];
    idx = AbsIndex(L, idx);
    lua_getfield(L, idx, "RightVector");
    ReadVector3At(L, lua_gettop(L), right);
    lua_pop(L, 1);
    lua_getfield(L, idx, "UpVector");
    ReadVector3At(L, lua_gettop(L), up);
    lua_pop(L, 1);
    lua_getfield(L, idx, "LookVector");
    ReadVector3At(L, lua_gettop(L), look);
    lua_pop(L, 1);
    // Row-major R00 R01 R02 R10 R11 R12 R20 R21 R22
    out[3] = right[0];
    out[4] = up[0];
    out[5] = -look[0];
    out[6] = right[1];
    out[7] = up[1];
    out[8] = -look[1];
    out[9] = right[2];
    out[10] = up[2];
    out[11] = -look[2];
    return true;
}

struct Keypoint
{
    double t = 0, a = 0, b = 0, c = 0, env = 0;
};

bool ReadNumberSequenceAt(lua_State *L, int idx, std::vector<Keypoint> &out)
{
    idx = AbsIndex(L, idx);
    lua_getfield(L, idx, "Keypoints");
    if (!lua_istable(L, -1))
    {
        lua_pop(L, 1);
        return false;
    }
    int n = static_cast<int>(lua_objlen(L, -1));
    for (int i = 1; i <= n; ++i)
    {
        lua_rawgeti(L, -1, i);
        Keypoint k;
        k.t = GetNumField(L, lua_gettop(L), "Time");
        k.a = GetNumField(L, lua_gettop(L), "Value");
        k.env = GetNumField(L, lua_gettop(L), "Envelope");
        out.push_back(k);
        lua_pop(L, 1);
    }
    lua_pop(L, 1);
    return true;
}

bool ReadColorSequenceAt(lua_State *L, int idx, std::vector<Keypoint> &out)
{
    idx = AbsIndex(L, idx);
    lua_getfield(L, idx, "Keypoints");
    if (!lua_istable(L, -1))
    {
        lua_pop(L, 1);
        return false;
    }
    int n = static_cast<int>(lua_objlen(L, -1));
    for (int i = 1; i <= n; ++i)
    {
        lua_rawgeti(L, -1, i);
        int kp = lua_gettop(L);
        Keypoint k;
        k.t = GetNumField(L, kp, "Time");
        k.env = GetNumField(L, kp, "Envelope");
        lua_getfield(L, kp, "Value");
        double rgb[3];
        if (lua_type(L, -1) == LUA_TUSERDATA)
            ReadColor3At(L, lua_gettop(L), rgb);
        else
        {
            rgb[0] = rgb[1] = rgb[2] = 0;
        }
        lua_pop(L, 1);
        k.a = rgb[0];
        k.b = rgb[1];
        k.c = rgb[2];
        out.push_back(k);
        lua_pop(L, 1);
    }
    lua_pop(L, 1);
    return true;
}

struct EncVal
{
    bool has = false;
    bool b = false;
    int64_t i = 0;
    double f[12] = {};
    std::string s;
    int ref = -1;
    bool custom = false;
    std::vector<Keypoint> keys;
};

EncVal ReadValue(lua_State *L, int instIdx, const PropDef &def,
                 const std::unordered_map<uintptr_t, int> &refs)
{
    EncVal v;
    instIdx = AbsIndex(L, instIdx);
    lua_getfield(L, instIdx, def.luaName);
    int idx = lua_gettop(L);

    switch (def.type)
    {
    case PropType::Bool:
        if (lua_isboolean(L, idx))
        {
            v.has = true;
            v.b = lua_toboolean(L, idx) != 0;
        }
        break;
    case PropType::String: {
        size_t len = 0;
        const char *s = lua_tolstring(L, idx, &len);
        if (s)
        {
            v.has = true;
            v.s.assign(s, len);
        }
        break;
    }
    case PropType::Int32:
    case PropType::Float32:
    case PropType::Float64:
        if (lua_isnumber(L, idx))
        {
            v.has = true;
            v.f[0] = lua_tonumber(L, idx);
            v.i = static_cast<int64_t>(v.f[0]);
        }
        break;
    case PropType::Enum:
        if (lua_isnumber(L, idx))
        {
            v.has = true;
            v.i = static_cast<int64_t>(lua_tonumber(L, idx));
        }
        else if (lua_type(L, idx) == LUA_TUSERDATA)
        {
            lua_getfield(L, idx, "Value");
            if (lua_isnumber(L, -1))
            {
                v.has = true;
                v.i = static_cast<int64_t>(lua_tonumber(L, -1));
            }
            lua_pop(L, 1);
        }
        break;
    case PropType::Vector2:
        if (lua_type(L, idx) == LUA_TUSERDATA)
        {
            v.has = true;
            ReadVector2At(L, idx, v.f);
        }
        break;
    case PropType::Vector3:
        if (lua_type(L, idx) == LUA_TUSERDATA)
        {
            v.has = true;
            ReadVector3At(L, idx, v.f);
        }
        break;
    case PropType::CFrame:
        if (lua_type(L, idx) == LUA_TUSERDATA)
        {
            v.has = true;
            ReadCFrameAt(L, idx, v.f);
        }
        break;
    case PropType::Color3:
        if (lua_type(L, idx) == LUA_TUSERDATA)
        {
            v.has = true;
            ReadColor3At(L, idx, v.f);
        }
        break;
    case PropType::Color3uint8:
        if (lua_type(L, idx) == LUA_TUSERDATA)
        {
            v.has = true;
            ReadColor3At(L, idx, v.f);
        }
        break;
    case PropType::BrickColor:
        if (lua_type(L, idx) == LUA_TUSERDATA)
        {
            v.has = true;
            v.i = static_cast<int64_t>(GetNumField(L, idx, "Number"));
            v.f[0] = static_cast<double>(v.i);
        }
        break;
    case PropType::UDim:
        if (lua_type(L, idx) == LUA_TUSERDATA)
        {
            v.has = true;
            double scale = 0, offset = 0;
            ReadUDimAt(L, idx, scale, offset);
            v.f[0] = scale;
            v.f[1] = offset;
        }
        break;
    case PropType::UDim2:
        if (lua_type(L, idx) == LUA_TUSERDATA)
        {
            v.has = true;
            ReadUDim2At(L, idx, v.f);
        }
        break;
    case PropType::Rect:
        if (lua_type(L, idx) == LUA_TUSERDATA)
        {
            v.has = true;
            lua_getfield(L, idx, "Min");
            ReadVector2At(L, lua_gettop(L), v.f);
            lua_pop(L, 1);
            lua_getfield(L, idx, "Max");
            ReadVector2At(L, lua_gettop(L), v.f + 2);
            lua_pop(L, 1);
        }
        break;
    case PropType::NumberRange:
        if (lua_type(L, idx) == LUA_TUSERDATA)
        {
            v.has = true;
            v.f[0] = GetNumField(L, idx, "Min");
            v.f[1] = GetNumField(L, idx, "Max");
        }
        break;
    case PropType::NumberSequence:
        if (lua_type(L, idx) == LUA_TUSERDATA)
        {
            v.has = true;
            ReadNumberSequenceAt(L, idx, v.keys);
        }
        break;
    case PropType::ColorSequence:
        if (lua_type(L, idx) == LUA_TUSERDATA)
        {
            v.has = true;
            ReadColorSequenceAt(L, idx, v.keys);
        }
        break;
    case PropType::PhysicalProperties:
        if (lua_type(L, idx) == LUA_TUSERDATA)
        {
            v.has = true;
            v.custom = true;
            v.f[0] = GetNumField(L, idx, "Density");
            v.f[1] = GetNumField(L, idx, "Friction");
            v.f[2] = GetNumField(L, idx, "Elasticity");
            v.f[3] = GetNumField(L, idx, "FrictionWeight");
            v.f[4] = GetNumField(L, idx, "ElasticityWeight");
        }
        break;
    case PropType::Referent:
        if (lua_type(L, idx) == LUA_TUSERDATA)
        {
            v.has = true;
            uintptr_t raw = RawInstanceAt(L, idx);
            auto it = refs.find(raw);
            v.ref = it == refs.end() ? -1 : it->second;
        }
        break;
    case PropType::Int64:
        if (lua_isnumber(L, idx))
        {
            v.has = true;
            v.i = static_cast<int64_t>(lua_tonumber(L, idx));
        }
        break;
    }

    lua_pop(L, 1);
    return v;
}

// ── Property encoding ───────────────────────────────────────────────────────

uint8_t TypeId(PropType type)
{
    switch (type)
    {
    case PropType::String: return 0x01;
    case PropType::Bool: return 0x02;
    case PropType::Int32: return 0x03;
    case PropType::Float32: return 0x04;
    case PropType::Float64: return 0x05;
    case PropType::UDim: return 0x06;
    case PropType::UDim2: return 0x07;
    case PropType::BrickColor: return 0x0b;
    case PropType::Color3: return 0x0c;
    case PropType::Vector2: return 0x0d;
    case PropType::Vector3: return 0x0e;
    case PropType::CFrame: return 0x10;
    case PropType::Enum: return 0x12;
    case PropType::Referent: return 0x13;
    case PropType::NumberSequence: return 0x15;
    case PropType::ColorSequence: return 0x16;
    case PropType::NumberRange: return 0x17;
    case PropType::Rect: return 0x18;
    case PropType::PhysicalProperties: return 0x19;
    case PropType::Color3uint8: return 0x1a;
    case PropType::Int64: return 0x1b;
    }
    return 0x01;
}

void EncodeProperty(std::string &out, PropType type, const std::vector<EncVal> &vals)
{
    switch (type)
    {
    case PropType::Bool:
        for (const auto &v : vals)
            out.push_back(v.b ? 1 : 0);
        break;
    case PropType::String:
        for (const auto &v : vals)
            PutString(out, v.s);
        break;
    case PropType::Int32:
    case PropType::Enum: {
        std::vector<int64_t> a;
        a.reserve(vals.size());
        for (const auto &v : vals)
            a.push_back(type == PropType::Enum ? v.i : static_cast<int64_t>(v.f[0]));
        PutI32Array(out, a);
        break;
    }
    case PropType::Float32: {
        std::vector<double> a;
        a.reserve(vals.size());
        for (const auto &v : vals)
            a.push_back(v.f[0]);
        PutF32Array(out, a);
        break;
    }
    case PropType::Float64:
        for (const auto &v : vals)
        {
            double d = v.f[0];
            uint64_t bits;
            std::memcpy(&bits, &d, sizeof(bits));
            for (int i = 0; i < 8; ++i)
                out.push_back(static_cast<char>((bits >> (i * 8)) & 0xff));
        }
        break;
    case PropType::Vector2: {
        std::vector<double> x, y;
        for (const auto &v : vals)
        {
            x.push_back(v.f[0]);
            y.push_back(v.f[1]);
        }
        PutF32Array(out, x);
        PutF32Array(out, y);
        break;
    }
    case PropType::Vector3: {
        std::vector<double> x, y, z;
        for (const auto &v : vals)
        {
            x.push_back(v.f[0]);
            y.push_back(v.f[1]);
            z.push_back(v.f[2]);
        }
        PutF32Array(out, x);
        PutF32Array(out, y);
        PutF32Array(out, z);
        break;
    }
    case PropType::CFrame: {
        for (const auto &v : vals)
            out.push_back(0); // orientation ID 0 = full matrix follows
        for (const auto &v : vals)
            for (int i = 3; i < 12; ++i)
                PutRawF32LE(out, v.f[i]);
        std::vector<double> x, y, z;
        for (const auto &v : vals)
        {
            x.push_back(v.f[0]);
            y.push_back(v.f[1]);
            z.push_back(v.f[2]);
        }
        PutF32Array(out, x);
        PutF32Array(out, y);
        PutF32Array(out, z);
        break;
    }
    case PropType::Color3: {
        std::vector<double> r, g, b;
        for (const auto &v : vals)
        {
            r.push_back(v.f[0]);
            g.push_back(v.f[1]);
            b.push_back(v.f[2]);
        }
        PutF32Array(out, r);
        PutF32Array(out, g);
        PutF32Array(out, b);
        break;
    }
    case PropType::Color3uint8: {
        std::vector<uint8_t> r, g, b;
        for (const auto &v : vals)
        {
            r.push_back(static_cast<uint8_t>(std::lround(std::clamp(v.f[0], 0.0, 1.0) * 255.0)));
            g.push_back(static_cast<uint8_t>(std::lround(std::clamp(v.f[1], 0.0, 1.0) * 255.0)));
            b.push_back(static_cast<uint8_t>(std::lround(std::clamp(v.f[2], 0.0, 1.0) * 255.0)));
        }
        out.append(reinterpret_cast<const char *>(r.data()), r.size());
        out.append(reinterpret_cast<const char *>(g.data()), g.size());
        out.append(reinterpret_cast<const char *>(b.data()), b.size());
        break;
    }
    case PropType::BrickColor: {
        std::vector<int64_t> a;
        for (const auto &v : vals)
            a.push_back(v.i);
        PutI32Array(out, a);
        break;
    }
    case PropType::UDim: {
        std::vector<double> scale;
        std::vector<int64_t> offset;
        for (const auto &v : vals)
        {
            scale.push_back(v.f[0]);
            offset.push_back(static_cast<int64_t>(v.f[1]));
        }
        PutF32Array(out, scale);
        PutI32Array(out, offset);
        break;
    }
    case PropType::UDim2: {
        std::vector<double> xs, ys;
        std::vector<int64_t> xo, yo;
        for (const auto &v : vals)
        {
            xs.push_back(v.f[0]);
            ys.push_back(v.f[1]);
            xo.push_back(static_cast<int64_t>(v.f[2]));
            yo.push_back(static_cast<int64_t>(v.f[3]));
        }
        PutF32Array(out, xs);
        PutF32Array(out, ys);
        PutI32Array(out, xo);
        PutI32Array(out, yo);
        break;
    }
    case PropType::Rect: {
        std::vector<double> a, b, c, d;
        for (const auto &v : vals)
        {
            a.push_back(v.f[0]);
            b.push_back(v.f[1]);
            c.push_back(v.f[2]);
            d.push_back(v.f[3]);
        }
        PutF32Array(out, a);
        PutF32Array(out, b);
        PutF32Array(out, c);
        PutF32Array(out, d);
        break;
    }
    case PropType::NumberRange:
        for (const auto &v : vals)
        {
            PutRawF32LE(out, v.f[0]);
            PutRawF32LE(out, v.f[1]);
        }
        break;
    case PropType::NumberSequence:
        for (const auto &v : vals)
        {
            PutU32LE(out, static_cast<uint32_t>(v.keys.size()));
            for (const auto &k : v.keys)
            {
                PutRawF32LE(out, k.t);
                PutRawF32LE(out, k.a);
                PutRawF32LE(out, k.env);
            }
        }
        break;
    case PropType::ColorSequence:
        for (const auto &v : vals)
        {
            PutU32LE(out, static_cast<uint32_t>(v.keys.size()));
            for (const auto &k : v.keys)
            {
                PutRawF32LE(out, k.t);
                PutRawF32LE(out, k.a);
                PutRawF32LE(out, k.b);
                PutRawF32LE(out, k.c);
                PutRawF32LE(out, k.env);
            }
        }
        break;
    case PropType::PhysicalProperties:
        for (const auto &v : vals)
        {
            out.push_back(v.custom ? 1 : 0);
            if (v.custom)
                for (int i = 0; i < 5; ++i)
                    PutRawF32LE(out, v.f[i]);
        }
        break;
    case PropType::Referent: {
        std::vector<int64_t> deltas;
        int64_t prev = 0;
        for (const auto &v : vals)
        {
            int64_t ref = v.ref;
            deltas.push_back(ref - prev);
            prev = ref;
        }
        PutI32Array(out, deltas);
        break;
    }
    case PropType::Int64: {
        std::vector<int64_t> a;
        for (const auto &v : vals)
            a.push_back(v.i);
        PutU64Array(out, a);
        break;
    }
    }
}

void AppendChunk(std::string &file, const char *name, const std::string &data)
{
    file.append(name, 4);
    PutU32LE(file, 0); // uncompressed
    PutU32LE(file, static_cast<uint32_t>(data.size()));
    PutU32LE(file, 0);
    file.append(data);
}

struct Node
{
    uintptr_t raw = 0;
    std::string className;
    int parent = -1;
    int srcIndex = -1;
    std::vector<int> children;
};

int IndexOf(const std::unordered_map<uintptr_t, int> &map, uintptr_t raw)
{
    auto it = map.find(raw);
    return it == map.end() ? -1 : it->second;
}

} // namespace

bool Save(lua_State *L, int rootIndex, int optionsIndex, bool isPlace, std::string &outRelativePath,
          std::string &error)
{
    error.clear();
    if (!L)
    {
        error = "invalid lua state";
        return false;
    }

    const int stackBase = lua_gettop(L);
    const int rootAbs = AbsIndex(L, rootIndex);
    const int optAbs = optionsIndex ? AbsIndex(L, optionsIndex) : 0;

    // ── Options ────────────────────────────────────────────────────────────
    std::string filePath;
    bool ignoreArchivable = false;
    bool savePlayerCharacters = false;
    bool savePlayers = false;
    bool saveNilInstances = false;
    std::unordered_set<uintptr_t> ignoreList;

    auto readBoolOption = [&](const char *name, bool &slot) {
        if (!optAbs || !lua_istable(L, optAbs))
            return;
        lua_getfield(L, optAbs, name);
        if (lua_isboolean(L, -1))
            slot = lua_toboolean(L, -1) != 0;
        lua_pop(L, 1);
    };

    if (optAbs && lua_istable(L, optAbs))
    {
        lua_getfield(L, optAbs, "FilePath");
        if (lua_type(L, -1) == LUA_TSTRING)
        {
            size_t len = 0;
            const char *s = lua_tolstring(L, -1, &len);
            filePath.assign(s, len);
        }
        lua_pop(L, 1);
        readBoolOption("IgnoreArchivable", ignoreArchivable);
        readBoolOption("SavePlayerCharacters", savePlayerCharacters);
        readBoolOption("SavePlayers", savePlayers);
        readBoolOption("SaveNilInstances", saveNilInstances);
        lua_getfield(L, optAbs, "IgnoreList");
        if (lua_istable(L, -1))
        {
            int n = static_cast<int>(lua_objlen(L, -1));
            for (int i = 1; i <= n; ++i)
            {
                lua_rawgeti(L, -1, i);
                uintptr_t raw = RawInstanceAt(L, -1);
                if (raw)
                    ignoreList.insert(raw);
                lua_pop(L, 1);
            }
        }
        lua_pop(L, 1);
    }

    // ── Collect instances ──────────────────────────────────────────────────
    std::vector<Node> collected;
    std::unordered_map<uintptr_t, int> indexByRaw;

    lua_newtable(L);
    const int instTable = lua_gettop(L);

    std::function<void(int)> addUserdata = [&](int udIdx) {
        udIdx = AbsIndex(L, udIdx);
        uintptr_t raw = RawInstanceAt(L, udIdx);
        if (!raw || indexByRaw.count(raw))
            return;
        int idx = static_cast<int>(collected.size());
        Node n;
        n.raw = raw;
        n.srcIndex = idx;
        collected.push_back(n);
        indexByRaw[raw] = idx;
        lua_pushvalue(L, udIdx);
        lua_rawseti(L, instTable, idx + 1);
    };

    std::function<void(int)> addTree = [&](int udIdx) {
        udIdx = AbsIndex(L, udIdx);
        addUserdata(udIdx);

        int top = lua_gettop(L);
        lua_getfield(L, udIdx, "GetDescendants");
        if (lua_isfunction(L, -1))
        {
            lua_pushvalue(L, udIdx);
            if (lua_pcall(L, 1, 1, 0) == 0 && lua_istable(L, -1))
            {
                int n = static_cast<int>(lua_objlen(L, -1));
                for (int i = 1; i <= n; ++i)
                {
                    lua_rawgeti(L, -1, i);
                    if (lua_type(L, -1) == LUA_TUSERDATA)
                        addUserdata(-1);
                    lua_pop(L, 1);
                }
            }
        }
        lua_settop(L, top);
    };

    if (lua_istable(L, rootAbs))
    {
        int n = static_cast<int>(lua_objlen(L, rootAbs));
        for (int i = 1; i <= n; ++i)
        {
            lua_rawgeti(L, rootAbs, i);
            if (lua_type(L, -1) == LUA_TUSERDATA)
                addTree(lua_gettop(L));
            lua_pop(L, 1);
        }
    }
    else if (lua_type(L, rootAbs) == LUA_TUSERDATA)
    {
        addTree(rootAbs);
    }

    if (saveNilInstances)
    {
        int top = lua_gettop(L);
        lua_getglobal(L, "getnilinstances");
        if (lua_isfunction(L, -1))
        {
            if (lua_pcall(L, 0, 1, 0) == 0 && lua_istable(L, -1))
            {
                int n = static_cast<int>(lua_objlen(L, -1));
                for (int i = 1; i <= n; ++i)
                {
                    lua_rawgeti(L, -1, i);
                    if (lua_type(L, -1) == LUA_TUSERDATA)
                        addUserdata(-1);
                    lua_pop(L, 1);
                }
            }
        }
        lua_settop(L, top);
    }

    if (collected.empty())
    {
        lua_settop(L, stackBase);
        error = "no instances to serialize";
        return false;
    }

    for (auto &n : collected)
    {
        lua_rawgeti(L, instTable, n.srcIndex + 1);
        GetStringField(L, -1, "ClassName", n.className);
        lua_pop(L, 1);
        if (n.className.empty())
            n.className = "Folder";
    }

    // Parent links.
    for (auto &n : collected)
    {
        lua_rawgeti(L, instTable, n.srcIndex + 1);
        lua_getfield(L, -1, "Parent");
        uintptr_t parentRaw = RawInstanceAt(L, -1);
        lua_pop(L, 2);
        if (parentRaw)
            n.parent = IndexOf(indexByRaw, parentRaw);
    }

    // Base keep decisions.
    std::vector<uint8_t> keep(collected.size(), 1);
    for (size_t i = 0; i < collected.size(); ++i)
    {
        Node &n = collected[i];
        if (ignoreList.count(n.raw))
            keep[i] = 0;
        if (!savePlayers && n.className == "Player")
            keep[i] = 0;
    }

    // Players' descendants follow the SavePlayerCharacters option.
    std::function<bool(int)> allowed = [&](int i) -> bool {
        if (i < 0 || i >= static_cast<int>(collected.size()))
            return false;
        if (!keep[i])
            return false;
        int p = collected[i].parent;
        if (p >= 0)
        {
            if (!allowed(p))
                return false;
            if (!savePlayerCharacters && collected[p].className == "Player")
                return false;
        }
        return true;
    };

    // Archivable handling: when not ignored, skip non-archivable descendants.
    if (!ignoreArchivable)
    {
        for (size_t i = 0; i < collected.size(); ++i)
        {
            if (collected[i].parent < 0)
                continue;
            lua_rawgeti(L, instTable, collected[i].srcIndex + 1);
            lua_getfield(L, -1, "Archivable");
            if (lua_isboolean(L, -1) && !lua_toboolean(L, -1))
                keep[i] = 0;
            lua_pop(L, 2);
        }
    }

    // ── Filter and remap ───────────────────────────────────────────────────
    std::vector<int> remap(collected.size(), -1);
    std::vector<Node> nodes;
    nodes.reserve(collected.size());
    for (size_t i = 0; i < collected.size(); ++i)
    {
        if (!allowed(static_cast<int>(i)))
            continue;
        remap[i] = static_cast<int>(nodes.size());
        Node n = collected[i];
        n.parent = -1;
        n.children.clear();
        nodes.push_back(n);
    }

    if (nodes.empty())
    {
        lua_settop(L, stackBase);
        error = "no serializable instances";
        return false;
    }

    for (size_t i = 0; i < collected.size(); ++i)
    {
        if (remap[i] < 0)
            continue;
        int p = collected[i].parent;
        int newParent = (p >= 0 && remap[p] >= 0) ? remap[p] : -1;
        nodes[remap[i]].parent = newParent;
        if (newParent >= 0)
            nodes[newParent].children.push_back(remap[i]);
    }

    std::unordered_map<uintptr_t, int> refByRaw;
    for (size_t i = 0; i < nodes.size(); ++i)
        refByRaw[nodes[i].raw] = static_cast<int>(i);

    // ── Class grouping ─────────────────────────────────────────────────────
    std::vector<std::string> classOrder;
    std::unordered_map<std::string, int> classId;
    std::unordered_map<std::string, std::vector<int>> members;

    for (size_t i = 0; i < nodes.size(); ++i)
    {
        const std::string &cn = nodes[i].className;
        if (!classId.count(cn))
        {
            classId[cn] = static_cast<int>(classOrder.size());
            classOrder.push_back(cn);
        }
        members[cn].push_back(static_cast<int>(i));
    }

    // ── Build file ─────────────────────────────────────────────────────────
    std::string file;
    const char magic[16] = {'<', 'r', 'o', 'b', 'l', 'o', 'x', '!',
                            static_cast<char>(0x89), static_cast<char>(0xff), '\r', '\n',
                            static_cast<char>(0x1a), '\n', 0, 0};
    file.append(magic, 14);
    file.push_back(0); // version u16 (low)
    file.push_back(0); // version u16 (high)
    PutU32LE(file, static_cast<uint32_t>(classOrder.size()));
    PutU32LE(file, static_cast<uint32_t>(nodes.size()));
    for (int i = 0; i < 8; ++i)
        file.push_back(0);

    // INST chunks.
    for (const std::string &cn : classOrder)
    {
        const std::vector<int> &list = members[cn];
        bool service = cn.size() >= 7 && cn.compare(cn.size() - 7, 7, "Service") == 0;
        if (!service)
        {
            static const char *kServices[] = {
                "Workspace", "Players", "Lighting", "ReplicatedFirst", "ReplicatedStorage",
                "ServerScriptService", "ServerStorage", "StarterGui", "StarterPack",
                "StarterPlayer", "SoundService", "Chat", "Teams", "MaterialService",
                "TextChatService", "JointsService", "Debris", "Selection", "NetworkClient"};
            for (const char *s : kServices)
            {
                if (cn == s)
                {
                    service = true;
                    break;
                }
            }
        }

        std::string chunk;
        PutU32LE(chunk, static_cast<uint32_t>(classId[cn]));
        PutString(chunk, cn);
        chunk.push_back(service ? 1 : 0);
        PutU32LE(chunk, static_cast<uint32_t>(list.size()));

        std::vector<int64_t> refs;
        refs.reserve(list.size());
        for (int i : list)
            refs.push_back(i);
        PutI32Array(chunk, refs);

        if (service)
            for (size_t i = 0; i < list.size(); ++i)
                chunk.push_back(1);

        AppendChunk(file, "INST", chunk);
    }

    // PROP chunks.
    for (const std::string &cn : classOrder)
    {
        const ClassDef *def = FindClass(cn.c_str());
        if (!def)
            continue;
        const std::vector<int> &list = members[cn];

        for (int p = 0; p < def->propCount; ++p)
        {
            const PropDef &pd = def->props[p];
            std::vector<EncVal> vals;
            vals.reserve(list.size());
            for (int i : list)
            {
                lua_rawgeti(L, instTable, nodes[i].srcIndex + 1);
                vals.push_back(ReadValue(L, lua_gettop(L), pd, refByRaw));
                lua_pop(L, 1);
            }

            std::string chunk;
            PutU32LE(chunk, static_cast<uint32_t>(classId[cn]));
            PutString(chunk, pd.binName);
            chunk.push_back(static_cast<char>(TypeId(pd.type)));
            EncodeProperty(chunk, pd.type, vals);
            AppendChunk(file, "PROP", chunk);
        }
    }

    // PRNT chunk, depth-first post-order for Studio compatibility.
    std::vector<int> order;
    order.reserve(nodes.size());
    std::function<void(int)> visit = [&](int i) {
        for (int c : nodes[i].children)
            visit(c);
        order.push_back(i);
    };
    for (size_t i = 0; i < nodes.size(); ++i)
        if (nodes[i].parent < 0)
            visit(static_cast<int>(i));

    std::string prnt;
    prnt.push_back(0); // version
    PutU32LE(prnt, static_cast<uint32_t>(order.size()));
    std::vector<int64_t> childRefs, parentRefs;
    int64_t prevChild = 0, prevParent = 0;
    for (int i : order)
    {
        int64_t child = i;
        int64_t parent = nodes[i].parent;
        childRefs.push_back(child - prevChild);
        parentRefs.push_back(parent - prevParent);
        prevChild = child;
        prevParent = parent;
    }
    PutI32Array(prnt, childRefs);
    PutI32Array(prnt, parentRefs);
    AppendChunk(file, "PRNT", prnt);

    const char endData[] = "</roblox>";
    std::string endChunk;
    endChunk.assign(endData, 9);
    AppendChunk(file, "END\x00", endChunk);

    // ── Resolve output path ────────────────────────────────────────────────
    if (filePath.empty())
    {
        char name[64];
        std::snprintf(name, sizeof(name), "saveinstance_%llu.%s",
                      static_cast<unsigned long long>(GetTickCount64()), isPlace ? "rbxl" : "rbxm");
        filePath = name;
    }

    std::filesystem::path rel;
    try
    {
        rel = std::filesystem::u8path(filePath);
    }
    catch (...)
    {
        lua_settop(L, stackBase);
        error = "invalid output path";
        return false;
    }

    std::string ext = rel.extension().string();
    if (ext.empty())
        rel += isPlace ? ".rbxl" : ".rbxm";

    std::filesystem::path base = Shared::workspace_folder;
    if (base.empty())
    {
        wchar_t desktop[MAX_PATH] = {};
        SHGetFolderPathW(NULL, CSIDL_DESKTOP, NULL, 0, desktop);
        base = std::filesystem::path(desktop);
    }
    std::filesystem::path full = rel.is_absolute() ? rel : (base / rel);

    std::error_code ec;
    if (full.has_parent_path())
        std::filesystem::create_directories(full.parent_path(), ec);

    std::ofstream out(full, std::ios::binary | std::ios::trunc);
    if (!out.is_open())
    {
        lua_settop(L, stackBase);
        error = "failed to open output file";
        return false;
    }
    out.write(file.data(), static_cast<std::streamsize>(file.size()));
    out.close();
    if (!out)
    {
        lua_settop(L, stackBase);
        error = "failed to write output file";
        return false;
    }

    outRelativePath = rel.generic_string();
    lua_settop(L, stackBase);
    return true;
}

} // namespace RbxSerialize
