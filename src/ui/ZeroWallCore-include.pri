
QT += gui network widgets

CONFIG += c++2a

# Common library (user-mode)
include($$PWD/../common/Common-include.pri)

# DNS integration
include($$PWD/../dns/ZeroWallDns-include.pri)

# 3rd party integrations
include($$PWD/3rdparty/3rdparty-include.pri)

INCLUDEPATH *= $$PWD
