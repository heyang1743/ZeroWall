
include($$PWD/ZeroWallDns-include.pri)

# Link to a static library
LIBS *= -L$$builddir/dns
LIBS *= -lZeroWallDnsLib
PRE_TARGETDEPS *= $$builddir/dns/ZeroWallDnsLib.lib
