// gs_section_path.h
//
// Resolves the section object path used by every tool in this toolkit.
//
// Default (env unset)          : the spec target
//                                \BaseNamedObjects\{52813408-...-be92ba}
// GS_SECTION_PATH starts with \ : used verbatim as the NT object path
// GS_SECTION_PATH other value   : treated as a leaf name under the CURRENT
//                                 session's \BaseNamedObjects -- a throwaway,
//                                 no-admin test section that cannot collide
//                                 with the real driver's global object.
//
// This exists purely so the tools can be exercised against a harmless test
// section (see SectionProducer.cpp) without ever opening the real driver's one.
#pragma once

#include <windows.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static const WCHAR* GS_DEFAULT_SECTION_PATH =
    L"\\BaseNamedObjects\\{52813408-3561-4705-820a-2b3b78be92ba}";

static void gsBuildSectionPath(WCHAR* out, size_t cch)
{
    const WCHAR* env = _wgetenv(L"GS_SECTION_PATH");
    if (!env || !env[0]) {
        wcscpy_s(out, cch, GS_DEFAULT_SECTION_PATH);
        return;
    }
    if (env[0] == L'\\') {
        wcscpy_s(out, cch, env);
        return;
    }
    DWORD sid = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &sid);
    swprintf(out, cch, L"\\Sessions\\%lu\\BaseNamedObjects\\%s", sid, env);
}
