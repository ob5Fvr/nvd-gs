// SectionPatch.cpp
//
// Live inspector/modifier for a named kernel section object (x64 / MSVC).
// Opens the target section writable, snapshots it into a private pagefile-backed
// section, applies caller-specified byte writes, optionally fires a display/GPU
// driver trigger so the driver re-reads the modified state, waits for a keypress,
// then restores the original bytes.
//
// Intended for research against a section created by a driver you own/control,
// on your own machine. Every write is preceded by a full memmove backup, and
// every post-write exit path restores from that backup unless --no-restore.
//
// NT functions resolved at runtime via GetProcAddress. ntdll.lib is linked only
// for RtlInitUnicodeString / NtClose / InitializeObjectAttributes (a macro).

#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <string>
#include <vector>
#include "gs_section_path.h"

#pragma comment(lib, "user32.lib")   // ChangeDisplaySettingsW / EnumDisplayDevicesW

// ---- Locally-defined NT types (GS_ prefix) --------------------------------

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
typedef NTSTATUS (NTAPI *fpNtCreateSection)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                            PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS (NTAPI *fpNtQuerySection)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (NTAPI *fpNtMapViewOfSection)(HANDLE, HANDLE, PVOID*, ULONG_PTR,
                                               SIZE_T, PLARGE_INTEGER, PSIZE_T,
                                               ULONG, ULONG, ULONG);
typedef NTSTATUS (NTAPI *fpNtUnmapViewOfSection)(HANDLE, PVOID);

static WCHAR g_sectionPath[512];   // resolved once in main() via gsBuildSectionPath

struct Ctx {
    fpNtOpenSection        pOpen;
    fpNtCreateSection      pCreate;
    fpNtQuerySection       pQuery;
    fpNtMapViewOfSection   pMap;
    fpNtUnmapViewOfSection pUnmap;

    HANDLE hTarget;
    PVOID  targetView;
    SIZE_T size;

    HANDLE hBackup;
    PVOID  backupView;

    bool   wrote;

    Ctx()
        : pOpen(NULL), pCreate(NULL), pQuery(NULL), pMap(NULL), pUnmap(NULL),
          hTarget(NULL), targetView(NULL), size(0),
          hBackup(NULL), backupView(NULL), wrote(false) {}
};

struct WriteOp {
    unsigned long long off;
    std::vector<unsigned char> bytes;
};

struct AppliedRange {
    unsigned long long off;
    SIZE_T len;
};

// --------------------------------------------------------------------------
// Small parsing / formatting helpers
// --------------------------------------------------------------------------

static std::string bytesToHex(const unsigned char* p, size_t n)
{
    static const char* H = "0123456789ABCDEF";
    std::string s;
    s.reserve(n * 3);
    for (size_t i = 0; i < n; ++i) {
        if (i) s += ' ';
        s += H[p[i] >> 4];
        s += H[p[i] & 0x0F];
    }
    return s;
}

static bool parseHexBytes(const std::string& in, std::vector<unsigned char>& out)
{
    std::string s;
    for (size_t i = 0; i < in.size(); ++i) {
        if (!isspace((unsigned char)in[i])) s += in[i];
    }
    if (s.empty() || (s.size() % 2) != 0) return false;
    for (size_t i = 0; i < s.size(); i += 2) {
        int hi = -1, lo = -1;
        char a = (char)tolower((unsigned char)s[i]);
        char b = (char)tolower((unsigned char)s[i + 1]);
        if (a >= '0' && a <= '9') hi = a - '0';
        else if (a >= 'a' && a <= 'f') hi = a - 'a' + 10;
        if (b >= '0' && b <= '9') lo = b - '0';
        else if (b >= 'a' && b <= 'f') lo = b - 'a' + 10;
        if (hi < 0 || lo < 0) return false;
        out.push_back((unsigned char)((hi << 4) | lo));
    }
    return true;
}

static bool parseOffset(const std::string& in, unsigned long long& out)
{
    const char* p = in.c_str();
    if (in.size() > 2 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
    char* end = NULL;
    unsigned long long v = _strtoui64(p, &end, 16);
    if (end == p || *end != 0) return false;
    out = v;
    return true;
}

// Minimal JSON string-value reader: from `from`, skip to ':' then read the next
// double-quoted literal (values in our schema contain no escapes).
static bool readJsonString(const std::string& s, size_t from, std::string& out)
{
    size_t colon = s.find(':', from);
    if (colon == std::string::npos) return false;
    size_t q1 = s.find('"', colon);
    if (q1 == std::string::npos) return false;
    size_t q2 = s.find('"', q1 + 1);
    if (q2 == std::string::npos) return false;
    out = s.substr(q1 + 1, q2 - (q1 + 1));
    return true;
}

// --------------------------------------------------------------------------
// Trigger functions
// --------------------------------------------------------------------------

static void trigger_nvapi(void)
{
    HMODULE hnv = LoadLibraryW(L"nvapi64.dll");
    if (!hnv) {
        printf("[*] nvapi: nvapi64.dll not present (non-NVIDIA system?)\n");
        return;
    }
    // Declare QueryInterface as returning a function pointer (FARPROC) so the
    // subsequent cast is function->function (avoids a data->function warning).
    typedef FARPROC (*pfnQueryInterface)(unsigned int);
    pfnQueryInterface NvAPI_QueryInterface =
        (pfnQueryInterface)GetProcAddress(hnv, "nvapi_QueryInterface");
    if (NvAPI_QueryInterface) {
        typedef int (*pfnInit)(void);
        pfnInit NvAPI_Initialize = (pfnInit)NvAPI_QueryInterface(0x0150E828);
        if (NvAPI_Initialize) {
            int r = NvAPI_Initialize();
            printf("[*] nvapi: NvAPI_Initialize() -> %d\n", r);
        } else {
            printf("[*] nvapi: NvAPI_Initialize entry not resolved\n");
        }
    } else {
        printf("[*] nvapi: nvapi_QueryInterface not found\n");
    }
    FreeLibrary(hnv);
}

static void trigger_display(void)
{
    ChangeDisplaySettingsW(NULL, 0);   // no-op mode change; forces a driver query
    printf("[*] display: ChangeDisplaySettingsW(NULL, 0) issued\n");
}

static void trigger_enumdisplay(void)
{
    for (DWORD i = 0; i < 8; ++i) {
        DISPLAY_DEVICEW dd;
        ZeroMemory(&dd, sizeof(dd));
        dd.cb = (DWORD)sizeof(dd);
        if (!EnumDisplayDevicesW(NULL, i, &dd, 0)) break;
        wprintf(L"[*] enumdisplay: Adapter %u: %s\n", i, dd.DeviceString);

        DISPLAY_DEVICEW monitor;
        ZeroMemory(&monitor, sizeof(monitor));
        monitor.cb = (DWORD)sizeof(monitor);
        EnumDisplayDevicesW(dd.DeviceName, 0, &monitor, 0);
    }
}

// D3DKMT structs (from d3dkmthk.h) defined inline.
typedef struct _GS_D3DKMT_OPENADAPTERFROMGDIDISPLAYNAME {
    WCHAR DeviceName[32];
    UINT  hAdapter;        // D3DKMT_HANDLE
    LUID  AdapterLuid;
    UINT  VidPnSourceId;   // D3DDDI_VIDEO_PRESENT_SOURCE_ID
} GS_D3DKMT_OPENADAPTER;

typedef struct _GS_D3DKMT_CLOSEADAPTER {
    UINT hAdapter;
} GS_D3DKMT_CLOSEADAPTER;

static void trigger_d3dkmt(void)
{
    typedef NTSTATUS (WINAPI *fpOpenAdapter)(GS_D3DKMT_OPENADAPTER*);
    typedef NTSTATUS (WINAPI *fpCloseAdapter)(const GS_D3DKMT_CLOSEADAPTER*);

    HMODULE hgdi = GetModuleHandleW(L"gdi32.dll");
    if (!hgdi) hgdi = LoadLibraryW(L"gdi32.dll");
    if (!hgdi) {
        printf("[*] d3dkmt: gdi32.dll unavailable\n");
        return;
    }
    fpOpenAdapter fnOpen =
        (fpOpenAdapter)GetProcAddress(hgdi, "D3DKMTOpenAdapterFromGdiDisplayName");
    fpCloseAdapter fnClose =
        (fpCloseAdapter)GetProcAddress(hgdi, "D3DKMTCloseAdapter");
    if (!fnOpen) {
        printf("[*] d3dkmt: D3DKMTOpenAdapterFromGdiDisplayName not found\n");
        return;
    }

    for (unsigned i = 1; i <= 8; ++i) {
        GS_D3DKMT_OPENADAPTER oa;
        ZeroMemory(&oa, sizeof(oa));
        swprintf(oa.DeviceName, 32, L"\\\\.\\DISPLAY%u", i);
        NTSTATUS s = fnOpen(&oa);
        if (!NT_ERROR(s)) {
            printf("[*] d3dkmt: opened \\\\.\\DISPLAY%u (hAdapter=0x%08X)\n",
                   i, (ULONG)oa.hAdapter);
            if (fnClose) {
                GS_D3DKMT_CLOSEADAPTER ca;
                ZeroMemory(&ca, sizeof(ca));
                ca.hAdapter = oa.hAdapter;
                fnClose(&ca);
            }
        }
    }
}

static void runTrigger(const std::string& name)
{
    if (name == "nvapi") {
        trigger_nvapi();
    } else if (name == "display") {
        trigger_display();
    } else if (name == "enumdisplay") {
        trigger_enumdisplay();
    } else if (name == "d3dkmt") {
        trigger_d3dkmt();
    } else if (name == "all") {
        trigger_nvapi();      Sleep(500);
        trigger_display();    Sleep(500);
        trigger_enumdisplay(); Sleep(500);
        trigger_d3dkmt();
    } else {
        printf("[!] unknown trigger '%s' (use nvapi|display|enumdisplay|d3dkmt|all)\n",
               name.c_str());
    }
}

// --------------------------------------------------------------------------
// Section setup / teardown
// --------------------------------------------------------------------------

static bool resolveNt(Ctx& c)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (!nt) { printf("[!] GetModuleHandleW(ntdll) failed\n"); return false; }
    c.pOpen   = (fpNtOpenSection)       GetProcAddress(nt, "NtOpenSection");
    c.pCreate = (fpNtCreateSection)     GetProcAddress(nt, "NtCreateSection");
    c.pQuery  = (fpNtQuerySection)      GetProcAddress(nt, "NtQuerySection");
    c.pMap    = (fpNtMapViewOfSection)  GetProcAddress(nt, "NtMapViewOfSection");
    c.pUnmap  = (fpNtUnmapViewOfSection)GetProcAddress(nt, "NtUnmapViewOfSection");
    if (!c.pOpen || !c.pCreate || !c.pQuery || !c.pMap || !c.pUnmap) {
        printf("[!] Failed to resolve one or more NT functions\n");
        return false;
    }
    return true;
}

static bool openTarget(Ctx& c, ACCESS_MASK access, ULONG protect)
{
    UNICODE_STRING    us;
    OBJECT_ATTRIBUTES oa;
    RtlInitUnicodeString(&us, g_sectionPath);
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);

    NTSTATUS stat = c.pOpen(&c.hTarget, access, &oa);
    if (NT_ERROR(stat)) {
        printf("[!] NtOpenSection failed: 0x%08X\n", (ULONG)stat);
        return false;
    }

    GS_SECTION_BASIC_INFO sbi = {0};
    SIZE_T retLen = 0;
    stat = c.pQuery(c.hTarget, GSSectionBasicInfo, &sbi, sizeof(sbi), &retLen);
    if (NT_ERROR(stat)) {
        printf("[!] NtQuerySection failed: 0x%08X\n", (ULONG)stat);
        return false;
    }
    c.size = (SIZE_T)sbi.MaximumSize.QuadPart;

    SIZE_T viewSz = 0;
    stat = c.pMap(c.hTarget, GetCurrentProcess(), &c.targetView, 0, 0, NULL,
                  &viewSz, GSViewUnmap, 0, protect);
    if (NT_ERROR(stat)) {
        printf("[!] NtMapViewOfSection(target) failed: 0x%08X\n", (ULONG)stat);
        return false;
    }
    if (viewSz != 0 && viewSz < c.size) c.size = viewSz;
    return true;
}

static bool makeBackup(Ctx& c)
{
    LARGE_INTEGER maxSize;
    maxSize.QuadPart = (LONGLONG)c.size;

    NTSTATUS stat = c.pCreate(&c.hBackup, SECTION_ALL_ACCESS, NULL, &maxSize,
                              PAGE_READWRITE, SEC_COMMIT, NULL);
    if (NT_ERROR(stat)) {
        printf("[!] NtCreateSection(backup) failed: 0x%08X\n", (ULONG)stat);
        return false;
    }
    SIZE_T viewSz = 0;
    stat = c.pMap(c.hBackup, GetCurrentProcess(), &c.backupView, 0, 0, NULL,
                  &viewSz, GSViewUnmap, 0, PAGE_READWRITE);
    if (NT_ERROR(stat)) {
        printf("[!] NtMapViewOfSection(backup) failed: 0x%08X\n", (ULONG)stat);
        return false;
    }
    memmove(c.backupView, c.targetView, c.size);
    printf("[*] Backup snapshot taken (%llu bytes)\n", (unsigned long long)c.size);
    return true;
}

static void closeAll(Ctx& c)
{
    if (c.backupView) c.pUnmap(GetCurrentProcess(), c.backupView);
    if (c.targetView) c.pUnmap(GetCurrentProcess(), c.targetView);
    if (c.hBackup)    NtClose(c.hBackup);
    if (c.hTarget)    NtClose(c.hTarget);
}

// Apply one write into the mapped target view, recording the range for restore.
static bool applyWrite(Ctx& c, const WriteOp& w, std::vector<AppliedRange>& applied)
{
    unsigned long long len = (unsigned long long)w.bytes.size();
    if (w.off + len > (unsigned long long)c.size) {
        printf("[!] write at 0x%llX (%llu bytes) exceeds section size %llu -- skipped\n",
               w.off, len, (unsigned long long)c.size);
        return false;
    }
    unsigned char* tp = (unsigned char*)c.targetView + w.off;
    std::string was = bytesToHex(tp, w.bytes.size());
    std::string now = bytesToHex(w.bytes.data(), w.bytes.size());
    printf("[*] Writing %llu bytes at 0x%llX | was: %s | now: %s\n",
           len, w.off, was.c_str(), now.c_str());

    memcpy(tp, w.bytes.data(), w.bytes.size());
    c.wrote = true;

    AppliedRange r;
    r.off = w.off;
    r.len = w.bytes.size();
    applied.push_back(r);
    return true;
}

static void restoreReverse(Ctx& c, const std::vector<AppliedRange>& applied)
{
    for (size_t i = applied.size(); i-- > 0; ) {
        const AppliedRange& r = applied[i];
        memcpy((unsigned char*)c.targetView + r.off,
               (unsigned char*)c.backupView + r.off, r.len);
    }
    printf("[*] Restored %zu range(s) from backup\n", applied.size());
}

// --------------------------------------------------------------------------
// Modes
// --------------------------------------------------------------------------

static int doDump(Ctx& c)
{
    if (!openTarget(c, SECTION_MAP_READ | SECTION_QUERY, PAGE_READONLY)) {
        return 1;
    }
    printf("[+] Section : %ls\n", g_sectionPath);
    printf("[+] Size    : %llu bytes\n", (unsigned long long)c.size);
    printf("[+] Base    : %p\n", c.targetView);
    printf("[+] First 64 bytes:\n    ");
    const unsigned char* p = (const unsigned char*)c.targetView;
    SIZE_T n = (c.size < 64) ? c.size : 64;
    for (SIZE_T i = 0; i < n; ++i) {
        printf("%02X ", p[i]);
        if ((i & 15) == 15 && (i + 1) < n) printf("\n    ");
    }
    printf("\n");
    return 0;
}

static bool loadPatchFile(const std::string& path, std::vector<WriteOp>& writes)
{
    FILE* f = fopen(path.c_str(), "rb");
    if (!f) { printf("[!] cannot open patch file: %s\n", path.c_str()); return false; }
    std::string json;
    char buf[4096];
    size_t got;
    while ((got = fread(buf, 1, sizeof(buf), f)) > 0) json.append(buf, got);
    fclose(f);

    std::string desc;
    if (readJsonString(json, json.find("\"description\""), desc)) {
        printf("[*] patch: %s\n", desc.c_str());
    }

    size_t pos = 0;
    while (true) {
        size_t o = json.find("\"offset\"", pos);
        if (o == std::string::npos) break;
        std::string offStr, bytesStr;
        if (!readJsonString(json, o + 8, offStr)) break;
        size_t b = json.find("\"bytes\"", o);
        if (b == std::string::npos) break;
        if (!readJsonString(json, b + 7, bytesStr)) break;

        WriteOp w;
        if (!parseOffset(offStr, w.off) || !parseHexBytes(bytesStr, w.bytes)) {
            printf("[!] bad patch entry: offset='%s' bytes='%s'\n",
                   offStr.c_str(), bytesStr.c_str());
            return false;
        }
        writes.push_back(w);
        pos = b + 7;
    }
    if (writes.empty()) { printf("[!] no writes found in patch file\n"); return false; }
    return true;
}

// --------------------------------------------------------------------------
// main
// --------------------------------------------------------------------------

static void usage(void)
{
    printf("usage:\n");
    printf("  SectionPatch.exe --dump\n");
    printf("  SectionPatch.exe --write <offset_hex> <hex_bytes> [--no-restore]\n");
    printf("  SectionPatch.exe --patch <patchfile.json>\n");
    printf("  SectionPatch.exe --trigger <nvapi|display|enumdisplay|d3dkmt|all>\n");
    printf("  (--trigger may also accompany --write / --patch)\n");
}

int main(int argc, char** argv)
{
    enum { MODE_NONE, MODE_DUMP, MODE_WRITE, MODE_PATCH, MODE_TRIGGER } mode = MODE_NONE;
    std::string writeOff, writeBytes, patchFile, triggerName;
    bool haveTrigger = false;
    bool noRestore   = false;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--dump") {
            mode = MODE_DUMP;
        } else if (a == "--write") {
            if (i + 2 >= argc) { printf("[!] --write needs <offset> <bytes>\n"); return 2; }
            mode = MODE_WRITE;
            writeOff   = argv[++i];
            writeBytes = argv[++i];
        } else if (a == "--patch") {
            if (i + 1 >= argc) { printf("[!] --patch needs <file>\n"); return 2; }
            mode = MODE_PATCH;
            patchFile = argv[++i];
        } else if (a == "--trigger") {
            if (i + 1 >= argc) { printf("[!] --trigger needs <name>\n"); return 2; }
            triggerName = argv[++i];
            haveTrigger = true;
            if (mode == MODE_NONE) mode = MODE_TRIGGER;
        } else if (a == "--no-restore") {
            noRestore = true;
        } else {
            printf("[!] unknown argument: %s\n", a.c_str());
            usage();
            return 2;
        }
    }

    if (mode == MODE_NONE) { usage(); return 2; }

    if (mode == MODE_TRIGGER) {   // trigger only: no section access needed
        runTrigger(triggerName);
        return 0;
    }

    gsBuildSectionPath(g_sectionPath, 512);

    Ctx c;
    if (!resolveNt(c)) return 1;

    if (mode == MODE_DUMP) {
        int rc = doDump(c);
        closeAll(c);
        return rc;
    }

    // --- write / patch: open writable, snapshot, apply ---
    if (!openTarget(c, SECTION_MAP_READ | SECTION_MAP_WRITE | SECTION_QUERY,
                    PAGE_READWRITE)) {
        closeAll(c);
        return 1;
    }
    if (!makeBackup(c)) {
        closeAll(c);
        return 1;
    }

    std::vector<WriteOp>      writes;
    std::vector<AppliedRange> applied;
    bool parsedOk = true;

    if (mode == MODE_WRITE) {
        WriteOp w;
        if (!parseOffset(writeOff, w.off) || !parseHexBytes(writeBytes, w.bytes)) {
            printf("[!] bad --write arguments: offset='%s' bytes='%s'\n",
                   writeOff.c_str(), writeBytes.c_str());
            parsedOk = false;
        } else {
            writes.push_back(w);
        }
    } else { // MODE_PATCH
        parsedOk = loadPatchFile(patchFile, writes);
    }

    bool applyOk = parsedOk;
    for (size_t i = 0; i < writes.size(); ++i) {
        if (!applyWrite(c, writes[i], applied)) applyOk = false;
    }

    if (c.wrote) {
        if (haveTrigger) {
            printf("[*] Firing trigger '%s' after write...\n", triggerName.c_str());
            runTrigger(triggerName);
        }
        printf("[*] Modifications live. Press ENTER to restore...");
        fflush(stdout);
        (void)getchar();

        if (mode == MODE_WRITE && noRestore) {
            printf("[*] --no-restore: leaving modifications in place\n");
        } else {
            restoreReverse(c, applied);
        }
    } else {
        printf("[!] no writes were applied\n");
    }

    closeAll(c);
    return applyOk ? 0 : 1;
}
