@rem Machine-specific paths for ZeroWall build scripts: call after setlocal

@for %%I in ("%~dp0..\..") do @set "ZEROWALL_ROOT=%%~fI"

@rem Visual Studio Build Tools: vcvars*.bat
@set "VCVARS_DIR=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build"

@rem Qt 6 paths (x64 and arm64)
@set "QT_STATIC_WIN10=C:\Qt\6.8.3\msvc2022_64"
@set "QT_STATIC_ARM64=C:\Qt\6.8.3\msvc2022_arm64"

@rem Slint C++ SDK path
@set "SLINT_SDK_DIR=%ZEROWALL_ROOT%\build\slint-sdk"

@rem jom for parallel builds (falls back to nmake with cl /MP if missing)
@set "JOM_PATH=C:\Qt\qtcreator-21.0.0\bin\jom\jom.exe"

@rem Inno Setup 7 for deploy\create-installer.bat
@set "INNO_HOME=C:\Program Files\Inno Setup 7"
