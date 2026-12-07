#pragma once

#include <lstate.h>

#include <string>

namespace RbxSerialize
{
// Serializes the instance(s) at rootIndex (an Instance or an array of
// Instances) into a Roblox binary model/place file. optionsIndex may point at
// a SaveInstanceOptions table, or 0 for defaults. isPlace selects the .rbxl
// default extension and DataModel handling.
//
// Returns true on success and fills outRelativePath with the workspace-relative
// path that was written. On failure returns false and fills error.
bool Save(lua_State *L, int rootIndex, int optionsIndex, bool isPlace, std::string &outRelativePath,
          std::string &error);
} // namespace RbxSerialize
