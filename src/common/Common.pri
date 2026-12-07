include($$PWD/Common-include.pri)

SOURCES += \
    $$PWD/fortcmnutl.c \
    $$PWD/fortconf.c \
    $$PWD/fortconf_conn.c \
    $$PWD/fortconf_valid.c \
    $$PWD/fortlog.c \
    $$PWD/fort_wildmatch.c \
    $$PWD/processhardening.cpp

win32 {
    SOURCES += \
        $$PWD/platform/cryptoprovider_win.cpp
}

HEADERS += \
    $$PWD/common.h \
    $$PWD/common_types.h \
    $$PWD/fortcmnutl.h \
    $$PWD/fortconf.h \
    $$PWD/fortconf_conn.h \
    $$PWD/fortconf_valid.h \
    $$PWD/fortdef.h \
    $$PWD/fortguid.h \
    $$PWD/fortlog.h \
    $$PWD/fort_wildmatch.h \
    $$PWD/platform/icryptoprovider.h \
    $$PWD/processhardening.h
