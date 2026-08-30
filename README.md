# SectionResearch

A small x64 Windows toolkit for **inspecting and analyzing** the contents of a
named kernel section object from user space, via the NT native API (ntdll)
directly.

Target section:

```
\BaseNamedObjects\{52813408-3561-4705-820a-2b3b78be92ba}
```

## Status of the three components

| # | Component            | State        | What it does                                            |
|---|----------------------|--------------|---------------------------------------------------------|
| 1 | `SectionDump.cpp`    | **included** | Opens the section **read-only**, dumps it to `section.bin`. |
| 2 | `analyze_section.py` | **included** | Offline structure/entropy/diff analysis of dumped `.bin` files. |
| 3 | `SectionPatch.cpp`   | **included** | LIVE in-place byte modification of the section + GPU/display driver triggers. |

Components 1 and 2 only **read** the section and analyze local files. Component 3
actively modifies the running section and pokes the display/GPU stack so the
driver re-reads it; it is intended for use against a section created by a driver
you own/control, on your own machine. Every write is preceded by a full backup
snapshot and restored on exit unless `--no-restore` is passed.

## Sequence of operations

The full lifecycle across all three tools (plus the optional test harness). The
`NtCreateSection` on the left is the driver — or, when testing, `SectionProducer`
— creating the section; everything else is user-mode.

```mermaid
sequenceDiagram
    autonumber
    actor R as Researcher CLI
    participant P as SectionProducer test-only
    participant D as SectionDump
    participant A as analyze_section.py
    participant SP as SectionPatch
    participant NT as ntdll NT-native
    participant SEC as Section object
    participant BK as Backup section
    participant GPU as Display/GPU driver

    Note over P,SEC: Phase 0 - test setup (skipped against the real driver)
    R->>P: run with GS_SECTION_PATH=GreenSectionTest
    P->>NT: NtCreateSection + NtMapViewOfSection
    NT->>SEC: create + map (session-local)
    P->>SEC: write synthetic header (ANVD/version/size/count)
    Note over P,SEC: producer holds the handle, keeping SEC alive

    Note over R,SEC: Phase 1 - capture (read-only)
    R->>D: SectionDump.exe
    D->>NT: GetProcAddress(Nt*)
    D->>NT: NtOpenSection MAP_READ/QUERY
    NT->>SEC: open handle
    D->>NT: NtQuerySection -> size
    D->>NT: NtMapViewOfSection PAGE_READONLY
    NT-->>D: mapped view
    D->>SEC: read bytes
    D-->>R: section.bin + first 64 bytes
    D->>NT: NtUnmapViewOfSection + NtClose

    Note over R,A: Phase 2 - analyze (offline, no section access)
    R->>A: analyze_section.py section.bin [before.bin]
    A->>A: structural + entropy (+ diff) passes
    A-->>R: table + section_map.json

    Note over R,GPU: Phase 3 - modify (backup-protected)
    R->>SP: SectionPatch --write off bytes [--trigger t] [--no-restore]
    SP->>NT: NtOpenSection MAP_READ/MAP_WRITE/QUERY
    SP->>NT: NtQuerySection -> size
    SP->>NT: NtMapViewOfSection PAGE_READWRITE
    NT-->>SP: target view
    SP->>NT: NtCreateSection pagefile PAGE_READWRITE SEC_COMMIT
    NT->>BK: create backup section
    SP->>BK: memmove backup <- target (snapshot)
    SP->>SEC: memcpy target+off <- new bytes (WRITE)
    opt --trigger given
        SP->>GPU: nvapi / display / enumdisplay / d3dkmt
        GPU->>SEC: driver re-reads modified state
    end
    SP-->>R: modifications live, wait for ENTER
    R-->>SP: ENTER
    alt restore (default)
        SP->>SEC: memcpy target <- backup (reverse order)
    else --no-restore
        Note over SP,SEC: modifications left in place
    end
    SP->>NT: unmap x2 + NtClose x2

    Note over R,SEC: cleanup
    R-->>P: ENTER / --seconds timer
    P->>SEC: NtUnmapViewOfSection + NtClose (section released)
```

## Build

Requires: MSVC (x64 Developer Command Prompt) + CMake >= 3.20.

```bat
cd SectionResearch
cmake -B build -A x64
cmake --build build --config Release
```

This produces `build\Release\SectionDump.exe`. `analyze_section.py` needs only
Python 3 (standard library — no pip packages).

## Safe testing (no driver, no risk)

Do **not** exercise the write/trigger path against the real driver's section
while developing. Two layers keep testing damage-free:

1. **VM + snapshot** for any test that must involve the real driver: run inside
   Hyper-V / VMware / VirtualBox, take a checkpoint first, roll back after.

2. **User-mode test harness** for exercising the tools' logic with zero kernel
   or driver involvement. `SectionProducer.exe` creates an ordinary named
   shared-memory section (owned by that process) and fills it with a synthetic
   header, and the `GS_SECTION_PATH` env var points the tools at it.

`GS_SECTION_PATH` semantics:

| value                         | resolves to                                             |
|-------------------------------|---------------------------------------------------------|
| *(unset)*                     | the real spec target `\BaseNamedObjects\{52813408-…}`   |
| starts with `\`               | used verbatim as the NT object path                     |
| any other value (e.g. `Test`) | `\Sessions\<id>\BaseNamedObjects\Test` (session-local, no admin) |

End-to-end test loop (two terminals; the harness targets a throwaway
session-local section, so it can never collide with the real global object):

```bat
:: terminal A -- create + hold the test section
set GS_SECTION_PATH=GreenSectionTest
SectionProducer.exe

:: terminal B -- point every tool at the same test section
set GS_SECTION_PATH=GreenSectionTest
SectionDump.exe
python analyze_section.py section.bin
SectionPatch.exe --write 0x8 "00 20 00 00"      :: writes, waits, restores
```

Expected shape of the output (verified against a synthetic section whose header
is `ANVD` / version=2 / size=0x1000 / count=3, a pointer at 0x100, dense data at
0x200):

```
SectionDump.exe
  [+] Size          : 4096 bytes
  [+] First 64 bytes:
      41 4E 56 44 02 00 00 00 00 10 00 00 03 00 00 00 ...

analyze_section.py
  0x00000000  4  41 4E 56 44   magic    section signature candidate
  0x00000004  4  02 00 00 00   version  value=2
  0x00000008  4  00 10 00 00   size     value=0x1000
  0x0000000C  4  03 00 00 00   version  value=3   (count field)
  ...entropy: 0x200 block ~8.0 [POINTER TABLE / COMPRESSED], rest [ZERO/PAD]

SectionPatch.exe --write 0x8 "00 20 00 00"
  [*] Backup snapshot taken (4096 bytes)
  [*] Writing 4 bytes at 0x8 | was: 00 10 00 00 | now: 00 20 00 00
  [*] Modifications live. Press ENTER to restore...
  [*] Restored 1 range(s) from backup
```

`--trigger` output depends on hardware: `nvapi` prints
`nvapi64.dll not present` on non-NVIDIA systems; `enumdisplay` lists the
installed display adapters; `display` / `d3dkmt` issue read-only display queries.

## Research workflow

### Phase 1 — capture

```bat
SectionDump.exe
```

Prints size, mapped base address, and the first 64 bytes, and writes the full
contents to `section.bin`.

### Phase 2 — observe change and diff

Copy the baseline aside, cause some legitimate driver activity, capture again,
then diff:

```bat
copy section.bin section_before.bin
:: ... let the system/driver run normally for a bit ...
SectionDump.exe
python analyze_section.py section.bin section_before.bin
```

`analyze_section.py`:

* **Structural pass** — classifies aligned DWORD/QWORD values as
  `magic` / `size` / `version` / `count` / `pointer` / `large_size`, prints a
  table, and writes `section_map.json`.
* **Entropy pass** — Shannon entropy per `0x100` block, sorted high→low, tagged
  `[ZERO/PAD]` / `[STRUCTURED DATA]` / `[DENSE DATA / TABLE]` /
  `[POINTER TABLE / COMPRESSED]`.
* **Diff pass** (when a second file is given) — prints each contiguous changed
  byte range, a DWORD delta for clean 4-byte changes, and cross-references the
  changed offset against `section_map.json`.

### Phase 3 — targeted modification

`SectionPatch.exe` opens the section writable, snapshots it into a private
pagefile-backed section, applies `--write` / `--patch` byte edits at caller
offsets, optionally fires `--trigger nvapi|display|enumdisplay|d3dkmt|all` to
force the display/GPU driver to re-read the modified state, waits for a keypress,
then restores the original bytes (reverse order) unless `--no-restore`.

```
SectionPatch.exe --dump
SectionPatch.exe --write <offset_hex> <hex_bytes> [--no-restore]
SectionPatch.exe --patch <patchfile.json>
SectionPatch.exe --trigger <nvapi|display|enumdisplay|d3dkmt|all>
```

Example patch file:

```json
{
  "description": "research patch",
  "writes": [
    { "offset": "0x8",   "bytes": "00 10 00 00",             "comment": "modify size field" },
    { "offset": "0x100", "bytes": "00 00 00 00 00 00 00 00", "comment": "zero pointer field" }
  ]
}
```

Trigger selection guide:

* `display` / `enumdisplay` — lightest touch; a no-op mode query / adapter
  enumeration that nudges the display driver to re-read shared state.
* `d3dkmt` — opens and immediately closes each `\\.\DISPLAYn` adapter via
  `D3DKMTOpenAdapterFromGdiDisplayName`; use when the section is tied to a
  kernel-mode GDI/DXGK adapter.
* `nvapi` — only relevant on NVIDIA systems (`nvapi64.dll` present); initializes
  the NvAPI query interface.
* `all` — runs the above in sequence with a short delay between each.
