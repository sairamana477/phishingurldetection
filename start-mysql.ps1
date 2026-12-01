# Starts the portable MySQL server unless one is already running on port 3306.
# Running a second mysqld on the same data directory fails with
# "The innodb_system data file 'ibdata1' must be writable".
$mysqlBin = "C:\Users\HP\mysql-portable\mysql-8.4.3-winx64\bin"
$iniFile  = "C:/Users/HP/mysql-portable/my.ini"

$listener = Get-NetTCPConnection -LocalPort 3306 -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
if ($listener) {
    $proc = Get-Process -Id $listener.OwningProcess -ErrorAction SilentlyContinue
    Write-Host "MySQL is already running (PID $($listener.OwningProcess), $($proc.ProcessName)). Nothing to do." -ForegroundColor Green
    Write-Host "To stop it:  & `"$mysqlBin\mysqladmin.exe`" -uroot -p -h127.0.0.1 shutdown"
    exit 0
}

Write-Host "Starting MySQL (press Ctrl+C to stop)..." -ForegroundColor Cyan
& "$mysqlBin\mysqld.exe" --defaults-file=$iniFile --console
