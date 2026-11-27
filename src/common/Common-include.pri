INCLUDEPATH *= $$PWD/..

# Windows 10/11 user-mode networking, WFP, COM, WMI QoS, ETW, IP Helper, Authenticode
LIBS *= -lfwpuclnt -ladvapi32 -lkernel32 -luser32 -lshell32 -luuid -lversion -lws2_32 -lwtsapi32 -lbcrypt -lole32 -loleaut32 -lwbemuuid -liphlpapi -ltdh -lwintrust -lcrypt32
