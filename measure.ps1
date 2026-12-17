param([int]$Samples=31)
$ErrorActionPreference='Stop'
$start=[Diagnostics.Stopwatch]::StartNew()
for($n=0;$n -lt $Samples;$n++){
 $all=Get-CimInstance Win32_PerfRawData_PerfProc_Process
 $group=@{}
 foreach($p in $all){
  if($p.Name -match '^HappRS(#\d+)?$'){$group[$p.IDProcess]='Rust'}
  if($p.Name -match '^Happ(#\d+)?$'){$group[$p.IDProcess]='Happ'}
  if($p.Name -eq 'happd'){$group[$p.IDProcess]='Service'}
 }
 for($step=0;$step -lt 6;$step++){
  foreach($p in $all){
   $parent=$group[$p.CreatingProcessID]
   if($parent -and !$group[$p.IDProcess]){
    if($parent -in 'Rust','WebView2','Core'){
     $group[$p.IDProcess]=if($p.Name -match '^msedgewebview2'){'WebView2'}else{'Core'}
    }else{$group[$p.IDProcess]='Service'}
   }
  }
 }
 $r=[ordered]@{Sample=$n;Rust=0;WebView2=0;Core=0;Happ=0;Service=0}
 foreach($p in $all){$key=$group[$p.IDProcess];if($key){$r[$key]+=[long]$p.WorkingSetPrivate}}
 $r['HappRS_Total']=$r.Rust+$r.WebView2+$r.Core
 $r['Happ_Total']=$r.Happ+$r.Service
 [pscustomobject]$r
 $delay=($n+1)*1000-$start.ElapsedMilliseconds
 if($delay -gt 0 -and $n+1 -lt $Samples){Start-Sleep -Milliseconds $delay}
}
