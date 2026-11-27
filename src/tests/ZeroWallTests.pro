TEMPLATE = subdirs

SUBDIRS = \
    ActivityTest \
    Common \
    ConfTest \
    DnsTest \
    LogBufferTest \
    StatTest \
    UtilTest

ActivityTest.depends = Common
ConfTest.depends = Common
DnsTest.depends = Common
LogBufferTest.depends = Common
StatTest.depends = Common
UtilTest.depends = Common
