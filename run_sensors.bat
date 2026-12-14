@echo off
setlocal enabledelayedexpansion

call :process_dir "benign"
call :process_dir "malicious\c2"
call :process_dir "malicious\dns_tunnel"

echo.
echo === All PCAPs processed into logs\ ===
exit /b 0

:process_dir
set "REL=%~1"
set "REL_UNIX=%REL:\=/%"

for %%f in ("pcaps\%REL%\*.pcap" "pcaps\%REL%\*.pcapng") do (
  set "NAME=%%~nf"
  set "FILE=%%~nxf"
  echo.
  echo ===================================================================
  echo Processing [%REL%\!FILE!]
  echo ===================================================================

  if not exist "logs\%REL%\!NAME!\zeek" mkdir "logs\%REL%\!NAME!\zeek"
  if not exist "logs\%REL%\!NAME!\suricata" mkdir "logs\%REL%\!NAME!\suricata"

  echo   [1/2] Running Zeek + JA4+...
  docker run --rm -v "%CD%\pcaps:/pcaps:ro" -v "%CD%\logs:/logs" -w "/logs/%REL_UNIX%/!NAME!/zeek" ndr-zeek zeek -C -r "/pcaps/%REL_UNIX%/!FILE!" local LogAscii::use_json=T

  echo   [2/2] Running Suricata ET Open...
  docker run --rm --entrypoint /usr/bin/suricata -v "%CD%\pcaps:/pcaps:ro" -v "%CD%\logs:/logs" ndr-suricata -k none -r "/pcaps/%REL_UNIX%/!FILE!" -l "/logs/%REL_UNIX%/!NAME!/suricata"
)
exit /b 0