@echo off
rem Regenerates the gen\ folder from the original executable.
rem Usage: generate.bat path\to\thereap.exe
rem Needs Python 3 with: py -m pip install pefile capstone
if "%~1"=="" (
    echo Usage: generate.bat path\to\thereap.exe
    exit /b 1
)
py "%~dp0tools\recomp.py" "%~1" "%~dp0gen" || exit /b 1
py "%~dp0tools\extract_res.py" "%~1" "%~dp0gen" > nul || exit /b 1
echo gen\ regenerated.
