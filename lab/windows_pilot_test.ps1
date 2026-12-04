# Windows pilot test: follows pilot/README.md on a GitHub Windows runner, against SQL Server installed
# by potatoqualitee/mssqlsuite. The workflow pipes all output (*>&1) to results/windows_sql<version>.txt;
# this script also copies the findings to results/windows_sql<version>_findings.txt.
#   ./lab/windows_pilot_test.ps1 -Version 2022 [-CollectMinutes 8] *>&1 | Tee-Object results/windows_sql2022.txt
param([string]$Version = "2022", [int]$CollectMinutes = 8)
$ErrorActionPreference = "Continue"
Set-Location (Split-Path -Parent $PSScriptRoot)
New-Item -ItemType Directory -Force results | Out-Null
$fail = @()
function Step($t) { Write-Host ""; Write-Host "=== $(Get-Date -Format HH:mm:ss) $t" }

Step "Environment"
python --version
python -c "import pymssql, platform; print('pymssql', pymssql.__version__, '|', platform.platform())"
Write-Host "sqlcmd: $((Get-Command sqlcmd).Source)"
# README step 2 uses Windows authentication (-E). Fall back to sa only if the runner account is not sysadmin.
$auth = @("-E")
sqlcmd -S localhost -E -C -b -Q "SET NOCOUNT ON; SELECT IS_SRVROLEMEMBER('sysadmin') AS sysadmin, @@VERSION AS version" -W
if ($LASTEXITCODE) { Write-Host "Windows auth failed; using sa"; $auth = @("-U", "sa", "-P", "dbatools.I0") }
# sqlcmd arguments for every call below. (A PowerShell function wrapping sqlcmd reads "-i" as its own
# -InformationAction, so sqlcmd is called directly with these splatted.)
$S = @("-S", "localhost") + $auth + @("-C", "-b")

Step "TCP/IP on port 1433 (Developer and Express editions ship with it off; pymssql needs TCP)"
if (-not (Test-NetConnection 127.0.0.1 -Port 1433 -InformationLevel Quiet -WarningAction SilentlyContinue)) {
    $inst = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL').MSSQLSERVER
    $tcp = "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$inst\MSSQLServer\SuperSocketNetLib\Tcp"
    Set-ItemProperty $tcp -Name Enabled -Value 1
    Set-ItemProperty "$tcp\IPAll" -Name TcpPort -Value "1433"
    Set-ItemProperty "$tcp\IPAll" -Name TcpDynamicPorts -Value ""
    Restart-Service MSSQLSERVER -Force
    Start-Sleep 15
    Write-Host "TCP/IP was off: enabled it on 1433 ($inst) and restarted SQL Server"
} else { Write-Host "TCP/IP already listening on 1433" }
if (-not (Test-NetConnection 127.0.0.1 -Port 1433 -InformationLevel Quiet -WarningAction SilentlyContinue)) { $fail += "tcp 1433" }

Step "Test database (Query Store on) and workload"
sqlcmd @S -i lab\windows\pilotdb.sql
if ($LASTEXITCODE) { $fail += "test database" }
$workload = Start-Job -ScriptBlock {
    param($auth, $mins)
    $end = (Get-Date).AddMinutes($mins)
    while ((Get-Date) -lt $end) {
        sqlcmd -S localhost @auth -C -d PilotDb -Q "SET NOCOUNT ON; DECLARE @i int = 0; WHILE @i < 300 BEGIN EXEC dbo.usp_OrdersByCustomer @c = @i; SET @i += 1; END" | Out-Null
    }
} -ArgumentList (,$auth), ($CollectMinutes + 2)

Step "README step 1: precheck.sql"
sqlcmd @S -i pilot\sql\precheck.sql -W
if ($LASTEXITCODE) { $fail += "precheck.sql" }

Step "README step 2: create the login (PowerShell loop as in the guide)"
$pw = "Pilot" + [guid]::NewGuid().ToString("N").Substring(0, 16) + "!a"
foreach ($db in 'PilotDb') {
    sqlcmd @S -v CollectorPassword="$pw" CollectorDb="$db" -i collector\sql\00_collector_login.sql -W
    if ($LASTEXITCODE) { $fail += "00_collector_login.sql ($db)" }
}

Step "README step 4: pilot.env (written with a BOM, as Notepad on Windows PowerShell 5 does) and check"
New-Item -ItemType Directory -Force pilot_data | Out-Null
$envText = (Get-Content pilot\pilot.env.example) -replace '^SHI_SERVER=.*', 'SHI_SERVER=127.0.0.1' `
                                                  -replace '^SHI_DATABASES=.*', 'SHI_DATABASES=PilotDb'
[IO.File]::WriteAllLines("$PWD\pilot_data\pilot.env", [string[]]$envText, (New-Object Text.UTF8Encoding $true))
$env:SHI_PASSWORD = $pw
python -m pilot check
if ($LASTEXITCODE) { $fail += "pilot check" }

Step "README step 5: collect in the background, change the schema at minute 3, stop at minute $CollectMinutes"
$collector = Start-Process python -ArgumentList "-m", "pilot", "collect" -NoNewWindow -PassThru `
    -RedirectStandardOutput pilot_data\collect_out.txt -RedirectStandardError pilot_data\collect_err.txt
Start-Sleep 180
sqlcmd @S -i lab\windows\change.sql
Write-Host "dropped IX_Orders_Customer, created IX_Orders_Amount + IX_Orders_Amount_Dup"
Start-Sleep (($CollectMinutes - 3) * 60)
python -m pilot stop
if (-not $collector.WaitForExit(90000)) { $fail += "pilot stop (collector still running after 90 s)"; $collector.Kill() }
Get-Content pilot_data\collect_out.txt
Get-Content pilot_data\collect_err.txt
python -m pilot status
if ($LASTEXITCODE) { $fail += "pilot status" }

Step "README step 6: report"
python -m pilot report --all
if ($LASTEXITCODE) { $fail += "pilot report" }
$rep = Get-ChildItem pilot_data -Directory -Filter "report_*" | Sort-Object Name | Select-Object -Last 1
$bundle = Get-ChildItem pilot_data -Filter "pilot_bundle_*.zip" | Select-Object -Last 1
if (-not $bundle) { $fail += "no bundle zip" }
if ($rep) {
    Copy-Item "$($rep.FullName)\findings.txt" "results/windows_sql${Version}_findings.txt"
    $findings = Get-Content "$($rep.FullName)\findings.txt" -Raw -Encoding utf8
    foreach ($want in "IX_Orders_Customer", "IX_Orders_Amount_Dup") {
        if ($findings -notmatch $want) { $fail += "no finding mentions $want" }
    }
    $tp = Get-Content "$($rep.FullName)\trust_pack.txt" -Raw
    Write-Host $tp
    if ($tp -notmatch "trust pack: PASS") { $fail += "trust pack" }
    $html = Get-Content "$($rep.FullName)\report.html" -Raw -Encoding utf8
    if ($html -notmatch [char]0x2192) { $fail += "report.html lost its UTF-8 characters" }
    python -m pilot score "$($rep.FullName)\findings_review.csv"
}
Stop-Job $workload -ErrorAction SilentlyContinue

Step "README step 7: remove the login"
$rm = sqlcmd @S -i pilot\sql\remove_login.sql -W
$rm
if (($rm -join "`n") -notmatch "REMOVED") { $fail += "remove_login.sql" }
python -m pilot check *> $null
if ($LASTEXITCODE -eq 0) { $fail += "pilot check still passes after removal" } else { Write-Host "check fails after removal, as expected" }

Step "Result"
if ($fail.Count) { Write-Host "WINDOWS PILOT TEST (SQL Server $Version): FAIL"; $fail | ForEach-Object { Write-Host "  - $_" } }
else { Write-Host "WINDOWS PILOT TEST (SQL Server $Version): PASS" }
exit ([int]($fail.Count -gt 0))
