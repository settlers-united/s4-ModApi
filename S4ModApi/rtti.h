///////////////////////////////////////////////////////////////////////////////
// GNU Lesser General Public License v3 (LGPL v3)
//
// Copyright (c) 2022 nyfrk <nyfrk@gmx.net> and contributors
//
// This file is part of S4ModApi.
//
// S4ModApi is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// S4ModApi is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with S4ModApi. If not, see <https://www.gnu.org/licenses/lgpl-3.0>.
///////////////////////////////////////////////////////////////////////////////

#pragma once

#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#include <string>
#include <unordered_map>

// Resolves the primary vtables of polymorphic classes of a module through the
// MSVC run-time type information (RTTI) that is compiled into the module.
// This makes it possible to identify game classes by name instead of by
// hardcoded vtable offsets that differ between game versions.
class RttiVtableMap {
public:
	// Scans the module for all type descriptors, complete object locators and
	// vtables. Only the primary vtables (object locator offset 0) are kept.
	// Returns the number of resolved classes.
	size_t Build(DWORD moduleBase);

	// Returns the primary vtable of the given class (eg. "CSettler") or 0 if
	// the class is not known.
	DWORD Find(const char* className) const;

	bool IsEmpty() const { return vtables.empty(); }

private:
	std::unordered_map<std::string, DWORD> vtables; // class name -> primary vtable address
};
