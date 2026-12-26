@echo off
setlocal
cd /d "%~dp0" || exit /b 1
if /i not "%CD%"=="%ProgramFiles%\OpenGuardKids" exit /b 1
python -I -c "import win32serviceutil" || exit /b 1
python protect_data.py || exit /b 1
python ipc.py || exit /b 1
python register_tray.py || exit /b 1
python service.py --startup auto install || exit /b 1
sc.exe failure OpenGuardKids reset= 86400 actions= restart/5000/restart/15000/restart/60000 || exit /b 1
sc.exe start OpenGuardKids
