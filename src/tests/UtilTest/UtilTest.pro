include(../Common/Common.pri)

HEADERS += \
    testconfwalkers.h \
    tst_bitutil.h \
    tst_confutil.h \
    tst_connfilter.h \
    tst_controlcommandutil.h \
    tst_dateutil.h \
    tst_domainfilter.h \
    tst_enginebackends.h \
    tst_expiringhash.h \
    tst_fileutil.h \
    tst_filterline.h \
    tst_formatutil.h \
    tst_ioccontainer.h \
    tst_netutil.h \
    tst_networkport.h \
    tst_ruletextparser.h \
    tst_stringutil.h \
    tst_telemetry.h \
    tst_timeperiod.h \
    tst_uitestutil.h \
    tst_wfpcompiler.h \
    tst_whitelist.h \
    tst_wildmatch.h \
    tst_zerowallapi.h

SOURCES += \
    tst_main.cpp

# Test Data
RESOURCES += data.qrc
