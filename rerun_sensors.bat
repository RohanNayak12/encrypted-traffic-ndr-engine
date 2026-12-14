@echo off
setlocal enabledelayedexpansion

call :zeek_dir "benign"
call :zeek_dir "malicious\c2"
call :zeek_dir "malicious\dns_tunnel"

echo.
echo === Zeek + JA4+ refresh complete ===
exit /b 0

:zeek_dir
set "REL=%~1"
set "REL_UNIX=%REL:\=/%"

for %%f in ("pcaps\%REL%\*.pcap" "pcaps\%REL%\*.pcapng") do (
  set "NAME=%%~nf"
  set "FILE=%%~nxf"
  echo Processing Zeek + JA4+ [%REL%\!FILE!]...
  if not exist "logs\%REL%\!NAME!\zeek" mkdir "logs\%REL%\!NAME!\zeek"
  docker run --rm -v "%CD%\pcaps:/pcaps:ro" -v "%CD%\logs:/logs" -w "/logs/%REL_UNIX%/!NAME!/zeek" ndr-zeek zeek -C -r "/pcaps/%REL_UNIX%/!FILE!" local packages LogAscii::use_json=T
)
exit /b 0