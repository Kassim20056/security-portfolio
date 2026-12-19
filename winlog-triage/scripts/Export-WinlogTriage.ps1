<#
.SYNOPSIS
  Export Windows Security and System events to JSON Lines for winlog-triage.

.DESCRIPTION
  Read-only collection script. Pulls the event IDs that winlog-triage analyses
  from the live logs (or from saved .evtx files with -EvtxPath), flattens each
  event's EventData into a "data" object, and writes one JSON object per line.
  Run from an elevated PowerShell prompt to read the Security log.

.EXAMPLE
  .\Export-WinlogTriage.ps1 -Hours 48 -OutFile C:\cases\ws01.jsonl

.EXAMPLE
  .\Export-WinlogTriage.ps1 -EvtxPath E:\evidence\Security.evtx -OutFile .\security.jsonl
#>
[CmdletBinding()]
param(
    [int]$Hours = 24,
    [string[]]$EvtxPath,
    [Parameter(Mandatory)][string]$OutFile
)

$securityIds = 1102,4624,4625,4648,4672,4688,4697,4698,4720,4728,4732,4756
$systemIds   = 104,7045
$since       = (Get-Date).AddHours(-$Hours)

function Get-Events {
    if ($EvtxPath) {
        foreach ($p in $EvtxPath) {
            Get-WinEvent -Path $p -ErrorAction SilentlyContinue |
                Where-Object { ($securityIds + $systemIds) -contains $_.Id }
        }
    } else {
        Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $securityIds; StartTime = $since } -ErrorAction SilentlyContinue
        Get-WinEvent -FilterHashtable @{ LogName = 'System';   Id = $systemIds;   StartTime = $since } -ErrorAction SilentlyContinue
    }
}

$writer = New-Object System.IO.StreamWriter($OutFile, $false, (New-Object System.Text.UTF8Encoding($false)))
$count = 0
try {
    foreach ($evt in Get-Events) {
        $xml  = [xml]$evt.ToXml()
        $data = [ordered]@{}
        foreach ($d in $xml.Event.EventData.Data) {
            if ($d.Name) { $data[$d.Name] = [string]$d.'#text' }
        }
        foreach ($d in $xml.Event.UserData.ChildNodes.ChildNodes) {   # 1102 keeps its fields in UserData
            $data[$d.LocalName] = [string]$d.InnerText
        }
        $record = [ordered]@{
            timestamp = $evt.TimeCreated.ToUniversalTime().ToString('o')
            event_id  = $evt.Id
            channel   = $evt.LogName
            computer  = $evt.MachineName
            record_id = $evt.RecordId
            data      = $data
        }
        $writer.WriteLine(($record | ConvertTo-Json -Compress -Depth 4))
        $count++
    }
} finally {
    $writer.Close()
}
$hash = (Get-FileHash -Algorithm SHA256 -Path $OutFile).Hash
Write-Host "Wrote $count events to $OutFile (SHA-256 $hash)"
