@echo off
setlocal enabledelayedexpansion
for %%f in ("pcaps\appsec\*.pcap") do (
  set "NAME=%%~nf"
  set "FILE=%%~nxf"
  echo Processing [appsec\!FILE!]...
  if not exist "logs\appsec\!NAME!\zeek" mkdir "logs\appsec\!NAME!\zeek"
  if not exist "logs\appsec\!NAME!\suricata" mkdir "logs\appsec\!NAME!\suricata"
  docker run --rm -v "%CD%\pcaps:/pcaps:ro" -v "%CD%\logs:/logs" -w "/logs/appsec/!NAME!/zeek" ndr-zeek zeek -C -r "/pcaps/appsec/!FILE!" local packages LogAscii::use_json=T
  docker run --rm -v "%CD%\pcaps:/pcaps:ro" -v "%CD%\logs:/logs" ndr-suricata suricata -r "/pcaps/appsec/!FILE!" -l "/logs/appsec/!NAME!/suricata" -k none
)