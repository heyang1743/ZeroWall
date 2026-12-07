TEMPLATE = subdirs

SUBDIRS = \
    ActivityTest \
    Common \
    ConfTest \
    DnsTest \
    LogBufferTest \
    PalTest \
    SecurityTest \
    StatTest \
    UtilTest

ActivityTest.depends = Common
ConfTest.depends = Common
DnsTest.depends = Common
LogBufferTest.depends = Common
PalTest.depends = Common
SecurityTest.depends = Common
StatTest.depends = Common
UtilTest.depends = Common
