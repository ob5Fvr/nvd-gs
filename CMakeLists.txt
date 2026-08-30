cmake_minimum_required(VERSION 3.20)
project(SectionResearch CXX)

set(CMAKE_CXX_STANDARD 17)
add_compile_options(/W4 /WX /O2 /EHsc /MT)

# Component 1 -- read-only inspector (always built).
add_executable(SectionDump SectionDump.cpp)
target_link_libraries(SectionDump ntdll)

# Component 3 -- SectionPatch performs LIVE, in-place modification of the
# section and fires display/GPU driver triggers. It also uses user32
# (ChangeDisplaySettingsW / EnumDisplayDevicesW) via an in-source
# `#pragma comment(lib, "user32.lib")`, so no extra link line is needed here.
add_executable(SectionPatch SectionPatch.cpp)
target_link_libraries(SectionPatch ntdll)

# Test harness (optional) -- creates a throwaway named section so the tools can
# be exercised with no kernel driver involved. See README "Safe testing".
add_executable(SectionProducer SectionProducer.cpp)
target_link_libraries(SectionProducer ntdll)
