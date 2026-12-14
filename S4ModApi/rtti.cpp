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

#include "rtti.h"
#include "Log.h"
#include <vector>

namespace {
	struct Range { DWORD begin, end; };

	// Collects the readable sections of a mapped PE image.
	std::vector<Range> GetReadableSections(DWORD base) {
		std::vector<Range> ranges;
		auto dos = (const IMAGE_DOS_HEADER*)base;
		if (dos->e_magic != IMAGE_DOS_SIGNATURE) return ranges;
		auto nt = (const IMAGE_NT_HEADERS32*)(base + dos->e_lfanew);
		if (nt->Signature != IMAGE_NT_SIGNATURE) return ranges;
		auto sec = IMAGE_FIRST_SECTION(nt);
		for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++) {
			if (!(sec->Characteristics & IMAGE_SCN_MEM_READ)) continue;
			DWORD size = max(sec->Misc.VirtualSize, sec->SizeOfRawData);
			if (size < 16) continue;
			ranges.push_back({ base + sec->VirtualAddress, base + sec->VirtualAddress + size });
		}
		return ranges;
	}

	// RTTI structures as emitted by MSVC for x86 (absolute pointers)
	struct TypeDescriptor {
		DWORD pVFTable;
		DWORD spare;
		char name[1]; // decorated name, eg. ".?AVCSettler@@"
	};
	struct CompleteObjectLocator {
		DWORD signature; // 0 on x86
		DWORD offset; // offset of this vtable in the complete class, 0 for the primary vtable
		DWORD cdOffset;
		DWORD pTypeDescriptor;
		DWORD pClassDescriptor;
	};
}

size_t RttiVtableMap::Build(DWORD moduleBase) {
	TRACE;
	vtables.clear();
	if (!moduleBase) return 0;
	const auto sections = GetReadableSections(moduleBase);

	// 1. find all type descriptors of classes (decorated names start with ".?AV")
	std::unordered_map<DWORD, std::string> typeDescriptors; // address -> undecorated class name
	for (auto& r : sections) {
		for (DWORD p = r.begin + 8; p + 8 < r.end; p++) {
			const char* s = (const char*)p;
			if (s[0] != '.' || s[1] != '?' || s[2] != 'A' || s[3] != 'V') continue;
			// the decorated name ends with "@@" followed by the terminating zero
			DWORD len = 4;
			while (p + len < r.end && len < 256 && s[len] >= 0x20 && s[len] < 0x7F) len++;
			if (p + len >= r.end || s[len] != '\0' || len < 7 || s[len - 1] != '@' || s[len - 2] != '@') continue;
			typeDescriptors[p - 8] = std::string(s + 4, len - 6);
			p += len;
		}
	}

	// 2. find the complete object locators of the primary vtables
	std::unordered_map<DWORD, const std::string*> locators; // address -> class name
	for (auto& r : sections) {
		for (DWORD p = r.begin; p + sizeof(CompleteObjectLocator) <= r.end; p += 4) {
			auto col = (const CompleteObjectLocator*)p;
			if (col->signature != 0 || col->offset != 0) continue;
			auto it = typeDescriptors.find(col->pTypeDescriptor);
			if (it != typeDescriptors.end()) locators[p] = &it->second;
		}
	}

	// 3. find the vtables. The dword in front of each vtable points to its locator.
	for (auto& r : sections) {
		for (DWORD p = r.begin; p + 8 <= r.end; p += 4) {
			auto it = locators.find(*(const DWORD*)p);
			if (it != locators.end()) vtables.emplace(*it->second, p + 4); // keep the first occurrence
		}
	}

	LOG("RTTI: resolved " << vtables.size() << " vtables (" << typeDescriptors.size() << " type descriptors)");
	return vtables.size();
}

DWORD RttiVtableMap::Find(const char* className) const {
	auto it = vtables.find(className);
	return it != vtables.end() ? it->second : 0;
}
