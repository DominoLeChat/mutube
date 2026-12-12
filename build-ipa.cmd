@echo off
rem Builds the MuTube IPA from a decrypted YouTube IPA (Windows).
rem   build-ipa.cmd YouTube_4.54.01_decrypted.ipa [mutube.ipa] [options of patcher.py]
rem Needs uv (winget install astral-sh.uv) and clang (winget install LLVM.LLVM).
setlocal
if "%~1"=="" (
  echo Utilisation : build-ipa.cmd ^<YouTube.ipa dechiffre^> [mutube.ipa] [options de patcher.py]
  exit /b 1
)
set "IN=%~f1"
set "OUT=%CD%\mutube.ipa"
shift
set "FIRST=%~1"
if not "%FIRST%"=="" if not "%FIRST:~0,1%"=="-" (
  set "OUT=%~f1"
  shift
)
where uv >nul 2>nul || (echo Erreur : uv n'est pas installe. Installe-le avec : winget install astral-sh.uv & exit /b 1)
where clang >nul 2>nul || (echo Erreur : clang n'est pas installe. Installe-le avec : winget install LLVM.LLVM & exit /b 1)
set "REST="
:collect
if "%~1"=="" goto run
set "REST=%REST% %1"
shift
goto collect
:run
pushd "%~dp0"
uv run patcher.py --in "%IN%" --out "%OUT%" %REST%
set "RC=%ERRORLEVEL%"
popd
if not "%RC%"=="0" exit /b %RC%
echo.
echo IPA prete : %OUT%
