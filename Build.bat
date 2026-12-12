@echo off
setlocal
cd /d "%~dp0"
set "SDK=%~1"
if not defined SDK set "SDK=%~dp0sdk"
if not exist "%SDK%\modloader.h" (
  echo Pass the path to the Mod Loader 2.4.0 SDK folder containing modloader.h.
  echo Example: Build.bat "D:\SteamLibrary\steamapps\common\Dirt Town\mods\mod_loader\sdk"
  exit /b 1
)
set "OUT=mods\DirtTown8Player"
if not exist "%OUT%\mod.toml" exit /b 1
where x86_64-w64-mingw32-clang++.exe >nul 2>nul
if errorlevel 1 goto visualstudio
x86_64-w64-mingw32-windres src\DirtTown8Player.rc -O coff -o info.o || exit /b 1
x86_64-w64-mingw32-clang++ -std=c++17 -Os -fno-exceptions -fno-rtti -ffreestanding -funwind-tables -Wall -Wextra -Werror -Wno-ignored-attributes -I"%SDK%" -shared -nostdlib -Wl,--entry,DllMain,--no-insert-timestamp,--nxcompat,--dynamicbase -s src\DirtTown8Player.cpp info.o -lkernel32 -o "%OUT%\DirtTown8Player.dll" || exit /b 1
del info.o
goto package
:visualstudio
where cl.exe >nul 2>nul
if errorlevel 1 (
  echo Run from the x64 Native Tools Command Prompt for Visual Studio 2022 or later, or use LLVM-MinGW.
  exit /b 1
)
rc /nologo /fo info.res src\DirtTown8Player.rc || exit /b 1
cl /nologo /std:c++17 /O2 /W4 /MT /LD /I"%SDK%" src\DirtTown8Player.cpp info.res /link /DYNAMICBASE /NXCOMPAT /OUT:"%OUT%\DirtTown8Player.dll" || exit /b 1
del info.res DirtTown8Player.obj
:package
powershell.exe -NoProfile -Command "$ErrorActionPreference='Stop'; Compress-Archive -Path '.\mods' -DestinationPath '.\DirtTown8Player.zip' -Force" || exit /b 1
echo Created DirtTown8Player.zip
