@echo off
rem Qingzhou command-line self-test (installed as the top-level "self-test" .cmd of the install directory).
rem Runs the checks that need neither the background service nor administrator rights; read only.
rem The report is printed here and saved to %LOCALAPPDATA% (see the user guide).
rem
rem This file is ASCII only on purpose, so no "chcp" is needed: cmd reads a batch file in the
rem console code page, and pure ASCII reads the same in every code page. The install path may
rem contain Chinese; %~dp0 is expanded by cmd itself and is not affected by the code page. The
rem program writes its Chinese report through the Unicode console API, not through the code page.
cd /d "%~dp0"
"%~dp0QingzhouService.exe" self-test
pause
