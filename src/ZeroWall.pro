TEMPLATE = subdirs

SUBDIRS += \
    dns \
    ui \
    ui_bin

dns.file = dns/ZeroWallDns.pro

ui.depends = dns
ui.file = ui/ZeroWallCore.pro

ui_bin.depends = ui
ui_bin.file = ui_bin/ZeroWallBin.pro

# Tests
tests {
    SUBDIRS += \
        tests

    tests.depends = ui
    tests.file = tests/ZeroWallTests.pro
}
