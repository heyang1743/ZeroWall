
include($$PWD/ZeroWallCore-include.pri)

# Link to a static library
LIBS *= -L$$builddir/ui
LIBS *= -lZeroWallCoreLib
PRE_TARGETDEPS *= $$builddir/ui/ZeroWallCoreLib.lib

# DNS
include($$PWD/../dns/ZeroWallDns.pri)

# Windows
LIBS *= -lntdll -lwinmm -lbcrypt -lcrypt32 -ladvapi32
