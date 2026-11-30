
MOC_DIR = .moc
OBJECTS_DIR = .obj
RCC_DIR = .rcc
UI_DIR = .ui

# Version
include($$PWD/version/ZeroWallVersion.pri)

# Windows MSVC PE Security Hardening (CFG, ASLR/High-Entropy, DEP, CET Shadow Stack, strip local PDB path)
# Use QMAKE_* under CONFIG(release, ...) so it also applies when force_debug_info (Breakpad) is enabled.
win32-msvc* {
    CONFIG(release, debug|release) {
        QMAKE_CFLAGS += /guard:cf
        QMAKE_CXXFLAGS += /guard:cf
        QMAKE_LFLAGS += /GUARD:CF /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /CETCOMPAT /PDBALTPATH:%_PDB%
    }
}
