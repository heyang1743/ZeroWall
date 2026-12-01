TEMPLATE = subdirs

SUBDIRS = \
    ActivityTest \
    Common \
    ConfTest \
    DnsTest \
    LogBufferTest \
    SecurityTest \
    StatTest \
    UtilTest

ActivityTest.depends = Common
ConfTest.depends = Common
DnsTest.depends = Common
LogBufferTest.depends = Common
SecurityTest.depends = Common
StatTest.depends = Common
UtilTest.depends = Common
