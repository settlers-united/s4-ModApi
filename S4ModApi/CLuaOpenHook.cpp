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

#include "globals.h" // g_isGE, hProcess
#include "hlib.h" // JmpPatch
#include "patterns.h"
#include "safemem.h"

#include "CLuaOpenHook.h"

static hlib::JmpPatch OnLuaOpenHook;
static DWORD backjmp, origjmp;

DWORD __stdcall CLuaOpenHook::OnLuaOpen() {
	TRACE;
	mutex.lock();
	auto observers = GetInstance().observers; // obtain a copy since the callbacks may modify the vector
	mutex.unlock();
	for (auto& observer : observers) {
		((LPS4LUAOPENCALLBACK)observer.callback)();
	}
	return 0;
}

static void __declspec(naked) __onLuaOpenHE() {
	__asm {
		call origjmp
		call CLuaOpenHook::OnLuaOpen
		jmp backjmp
	}
}

static DWORD luaStateGE; // address of the global that holds the current lua state

static void __declspec(naked) __onLuaOpenGE() {
	__asm {
		call origjmp
		// esi is the script engine, [esi+0Ch] its lua state wrapper. Make sure that the 
		// callbacks operate on the state that has just been created.
		mov eax, [esi + 0Ch]
		test eax, eax
		jz skip
		mov eax, [eax]
		mov ecx, luaStateGE
		mov [ecx], eax
		call CLuaOpenHook::OnLuaOpen
	skip:
		jmp backjmp
	}
}

CLuaOpenHook& CLuaOpenHook::GetInstance() {
	static CLuaOpenHook inst;
	return inst;
}

bool CLuaOpenHook::Init() {
	TRACE;
	if (!g_Patterns.OnLuaOpenHook) return false;

	DWORD addr = g_Patterns.OnLuaOpenHook;
	if (!addr) return false;
	// HE: call right after the lua state has been created
	// GE: call that registers the function tables of the game (Game, Settlers, Buildings, ...).
	//     It is the last step when the game creates its script state, before the map script is loaded.
	addr += g_isGE ? 13 : 30;
	DWORD off = READ_AT((LPCVOID)addr, 1);
	if (!off) return false;
	origjmp = addr + off + 5;
	backjmp = addr + 5;
	if (g_isGE) {
		luaStateGE = READ_AT(g_Patterns.Lua, 18);
		if (!luaStateGE) return false;
	}
	OnLuaOpenHook = hlib::JmpPatch(addr, (DWORD)(g_isGE ? __onLuaOpenGE : __onLuaOpenHE));

	return true;
}

void CLuaOpenHook::Patch() {
	TRACE;
	OnLuaOpenHook.patch();
}

void CLuaOpenHook::Unpatch() {
	TRACE;
	OnLuaOpenHook.unpatch();
}

CLuaOpenHook::CLuaOpenHook() { TRACE; }
