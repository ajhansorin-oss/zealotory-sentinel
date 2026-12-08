$count = 1000
Write-Host "spawner pid=$PID"
for ($i = 0; $i -lt $count; $i++) {
    cmd.exe /c exit 0
}
Write-Host "spawned $count"