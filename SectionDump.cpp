// SectionDump.cpp
//
// Minimal, READ-ONLY inspector for a named kernel section object.
// Opens the target section, maps a read-only view, and writes the full
// contents to section.bin. It never modifies the section.
//
// x64 / MSVC. NT functions resolved at runtime via GetProcAddress.
// ntdll.lib is linked ONLY for RtlInitUnicodeString / NtClose /
// InitializeObjectAttributes (a macro). All Nt* section calls go through
// runtime-resolved function pointers.

#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include "gs_section_path.h"

// ---- Locally-defined NT types (GS_ prefix to avoid SDK collisions) --------

typedef enum _GS_SECTION_INFO_CLASS {
    GSSectionBasicInfo = 0
} GS_SECTION_INFO_CLASS;

typedef struct _GS_SECTION_BASIC_INFO {
    PVOID         BaseAddress;
    ULONG         AllocationAttributes;
    LARGE_INTEGER MaximumSize;
} GS_SECTION_BASIC_INFO;

typedef enum _GS_SECTION_INHERIT {
    GSViewShare = 1,
    GSViewUnmap = 2
} GS_SECTION_INHERIT;

#ifdef NT_ERROR
#undef NT_ERROR   // winternl.h defines an equivalent one; use ours verbatim
#endif
#define NT_ERROR(s) ((ULONG)(s) >> 30 == 3)

// ---- Runtime-resolved NT function pointer types ---------------------------

typedef NTSTATUS (NTAPI *fpNtOpenSection)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS (NTAPI *fpNtQuerySection)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (NTAPI *fpNtMapViewOfSection)(HANDLE, HANDLE, PVOID*, ULONG_PTR,
                                               SIZE_T, PLARGE_INTEGER, PSIZE_T,
                                               ULONG, ULONG, ULONG);
typedef NTSTATUS (NTAPI *fpNtUnmapViewOfSection)(HANDLE, PVOID);

int main(void)
{
    WCHAR sectionPath[512];
    // --- declare every local before any goto (C++ forbids jumping over
    //     an initializer that is in scope at the label) ---
    HMODULE                nt      = NULL;
    fpNtOpenSection        pOpen   = NULL;
    fpNtQuerySection       pQuery  = NULL;
    fpNtMapViewOfSection   pMap    = NULL;
    fpNtUnmapViewOfSection pUnmap  = NULL;

    HANDLE                 hSec    = NULL;
    PVOID                  base    = NULL;
    SIZE_T                 viewSz  = 0;
    SIZE_T                 retLen  = 0;
    SIZE_T                 dumpSz  = 0;
    FILE*                  f       = NULL;
    NTSTATUS               stat    = 0;
    GS_SECTION_BASIC_INFO  sbi     = {0};

    UNICODE_STRING    us;
    OBJECT_ATTRIBUTES oa;

    nt = GetModuleHandleW(L"ntdll.dll");
    if (nt == NULL) {
        printf("[!] GetModuleHandleW(ntdll) failed\n");
        return 1;
    }

    pOpen  = (fpNtOpenSection)       GetProcAddress(nt, "NtOpenSection");
    pQuery = (fpNtQuerySection)      GetProcAddress(nt, "NtQuerySection");
    pMap   = (fpNtMapViewOfSection)  GetProcAddress(nt, "NtMapViewOfSection");
    pUnmap = (fpNtUnmapViewOfSection)GetProcAddress(nt, "NtUnmapViewOfSection");
    if (!pOpen || !pQuery || !pMap || !pUnmap) {
        printf("[!] Failed to resolve one or more NT functions\n");
        return 1;
    }

    gsBuildSectionPath(sectionPath, 512);
    RtlInitUnicodeString(&us, sectionPath);
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);

    stat = pOpen(&hSec, SECTION_MAP_READ | SECTION_QUERY, &oa);
    if (NT_ERROR(stat)) {
        printf("[!] NtOpenSection failed: 0x%08X\n", (ULONG)stat);
        goto cleanup;
    }

    stat = pQuery(hSec, GSSectionBasicInfo, &sbi, sizeof(sbi), &retLen);
    if (NT_ERROR(stat)) {
        printf("[!] NtQuerySection failed: 0x%08X\n", (ULONG)stat);
        goto cleanup;
    }

    stat = pMap(hSec, GetCurrentProcess(), &base, 0, 0, NULL, &viewSz,
                GSViewUnmap, 0, PAGE_READONLY);
    if (NT_ERROR(stat)) {
        printf("[!] NtMapViewOfSection failed: 0x%08X\n", (ULONG)stat);
        goto cleanup;
    }

    dumpSz = (SIZE_T)sbi.MaximumSize.QuadPart;
    if (viewSz != 0 && viewSz < dumpSz) {
        dumpSz = viewSz;   // never read past the mapped view
    }

    f = fopen("section.bin", "wb");
    if (f == NULL) {
        printf("[!] fopen(section.bin) failed\n");
        goto cleanup;
    }
    if (dumpSz != 0) {
        fwrite(base, 1, dumpSz, f);
    }
    fclose(f);
    f = NULL;

    printf("[+] Section       : %ls\n", sectionPath);
    printf("[+] Size          : %llu bytes\n", (unsigned long long)dumpSz);
    printf("[+] Mapped base   : %p\n", base);
    printf("[+] Alloc attrs   : 0x%08X\n", (ULONG)sbi.AllocationAttributes);
    printf("[+] Wrote         : section.bin\n");
    printf("[+] First 64 bytes:\n    ");
    {
        const unsigned char* p = (const unsigned char*)base;
        SIZE_T n = (dumpSz < 64) ? dumpSz : 64;
        for (SIZE_T i = 0; i < n; ++i) {
            printf("%02X ", p[i]);
            if ((i & 15) == 15 && (i + 1) < n) {
                printf("\n    ");
            }
        }
        printf("\n");
    }

cleanup:
    if (f != NULL) {
        fclose(f);
    }
    if (base != NULL) {
        pUnmap(GetCurrentProcess(), base);
    }
    if (hSec != NULL) {
        NtClose(hSec);
    }
    return NT_ERROR(stat) ? 1 : 0;
}
