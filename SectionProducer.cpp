// SectionProducer.cpp  --  TEST HARNESS ONLY
//
// Creates a named section at the toolkit's target path (normally a throwaway
// session-local test name via GS_SECTION_PATH), fills it with a synthetic
// header layout, and holds it open so SectionDump / SectionPatch have something
// harmless to operate on. It does NOT involve any kernel driver -- it is an
// ordinary user-mode named shared-memory section owned by this process.
//
//   set GS_SECTION_PATH=GreenSectionTest
//   SectionProducer.exe            (holds until ENTER)
//   SectionProducer.exe --seconds 30
//
// x64 / MSVC. NT calls resolved via GetProcAddress (same pattern as the tools).

#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "gs_section_path.h"

#ifdef NT_ERROR
#undef NT_ERROR
#endif
#define NT_ERROR(s) ((ULONG)(s) >> 30 == 3)

typedef NTSTATUS (NTAPI *fpNtCreateSection)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                            PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS (NTAPI *fpNtMapViewOfSection)(HANDLE, HANDLE, PVOID*, ULONG_PTR,
                                               SIZE_T, PLARGE_INTEGER, PSIZE_T,
                                               ULONG, ULONG, ULONG);
typedef NTSTATUS (NTAPI *fpNtUnmapViewOfSection)(HANDLE, PVOID);

static const SIZE_T kSize = 0x1000;

int main(int argc, char** argv)
{
    unsigned holdSeconds = 0;   // 0 => wait for ENTER
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--seconds") == 0 && i + 1 < argc) {
            holdSeconds = (unsigned)strtoul(argv[++i], NULL, 10);
        }
    }

    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    fpNtCreateSection      pCreate = (fpNtCreateSection)     GetProcAddress(nt, "NtCreateSection");
    fpNtMapViewOfSection   pMap    = (fpNtMapViewOfSection)  GetProcAddress(nt, "NtMapViewOfSection");
    fpNtUnmapViewOfSection pUnmap  = (fpNtUnmapViewOfSection)GetProcAddress(nt, "NtUnmapViewOfSection");
    if (!pCreate || !pMap || !pUnmap) {
        printf("[!] failed to resolve NT functions\n");
        return 1;
    }

    WCHAR path[512];
    gsBuildSectionPath(path, 512);

    UNICODE_STRING    us;
    OBJECT_ATTRIBUTES oa;
    RtlInitUnicodeString(&us, path);
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);

    LARGE_INTEGER maxSize;
    maxSize.QuadPart = (LONGLONG)kSize;

    HANDLE hSec = NULL;
    NTSTATUS stat = pCreate(&hSec, SECTION_ALL_ACCESS, &oa, &maxSize,
                            PAGE_READWRITE, SEC_COMMIT, NULL);
    if (NT_ERROR(stat)) {
        printf("[!] NtCreateSection failed: 0x%08X (path in use, or needs privilege?)\n",
               (ULONG)stat);
        return 1;
    }

    PVOID  view   = NULL;
    SIZE_T viewSz = 0;
    stat = pMap(hSec, GetCurrentProcess(), &view, 0, 0, NULL, &viewSz,
                2 /* ViewUnmap */, 0, PAGE_READWRITE);
    if (NT_ERROR(stat)) {
        printf("[!] NtMapViewOfSection failed: 0x%08X\n", (ULONG)stat);
        NtClose(hSec);
        return 1;
    }

    // --- synthetic header layout the analyzer can classify ---
    unsigned char* p = (unsigned char*)view;
    memset(p, 0, kSize);
    memcpy(p + 0x00, "ANVD", 4);                                  // magic
    *(ULONG*)(p + 0x04) = 2;                                       // version
    *(ULONG*)(p + 0x08) = 0x1000;                                 // size
    *(ULONG*)(p + 0x0C) = 3;                                      // count
    *(unsigned long long*)(p + 0x100) = 0x00007ff600000000ull;    // fake pointer
    for (SIZE_T i = 0x200; i < 0x300; ++i) {
        p[i] = (unsigned char)((i * 37 + 11) & 0xFF);             // dense region
    }

    printf("[+] Created test section: %ls\n", path);
    printf("[+] Size               : %llu bytes\n", (unsigned long long)kSize);
    printf("[+] Layout             : magic/version/size/count @0, pointer @0x100, data @0x200\n");
    if (holdSeconds) {
        printf("[+] Holding for %u seconds...\n", holdSeconds);
        fflush(stdout);
        Sleep(holdSeconds * 1000);
    } else {
        printf("[+] Holding. Press ENTER to release the section...");
        fflush(stdout);
        (void)getchar();
    }

    pUnmap(GetCurrentProcess(), view);
    NtClose(hSec);
    printf("[+] Released.\n");
    return 0;
}
