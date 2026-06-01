#Requires -Version 5.1
# DC Weak Crypto Monitor - Console Version
# READ ONLY

Add-Type -AssemblyName System.DirectoryServices.ActiveDirectory

# --- DC LIST ---
function Get-DCList {
    $list = @()
    try {
        $domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
        foreach ($dc in $domain.DomainControllers) { $list += $dc.Name }
    } catch {}
    if ($list.Count -eq 0) { $list += $env:COMPUTERNAME }
    return $list
}

# --- MENU ---
function Show-Menu($title, $options) {
    Write-Host ""
    Write-Host "  $title" -ForegroundColor Cyan
    Write-Host "  $("-" * $title.Length)" -ForegroundColor DarkGray
    for ($i = 0; $i -lt $options.Count; $i++) {
        Write-Host "  [$($i+1)] $($options[$i])" -ForegroundColor White
    }
    Write-Host ""
    do {
        $sel = Read-Host "  Secim"
        $idx = [int]$sel - 1
    } while ($idx -lt 0 -or $idx -ge $options.Count)
    return $idx
}

# --- PARSE KERB (4768/4769) ---
function Parse-Kerb($ev) {
    try {
        # XML parse - Properties[] index'i event schema'ya gore degisebilir
        # XML kesin ve tasinabilir
        $xml = [xml]$ev.ToXml()
        $ns  = New-Object Xml.XmlNamespaceManager($xml.NameTable)
        $ns.AddNamespace("e","http://schemas.microsoft.com/win/2004/08/events/event")
        $d = @{}
        foreach ($n in $xml.SelectNodes("//e:Data", $ns)) {
            if ($n.Name) { $d[$n.Name] = "$($n.'#text')" }
        }
        $encInt = 0
        try { $encInt = [Convert]::ToInt32($d["TicketEncryptionType"], 16) } catch {}
        $ip = $d["IpAddress"] -replace "::ffff:", "" -replace "^-$", ""
        $ip = $ip.Trim()
        [PSCustomObject]@{
            Tarih     = $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
            EvtID     = $ev.Id
            Tur       = if ($ev.Id -eq 4768) { "TGT" } else { "TGS" }
            Kullanici = $d["TargetUserName"]
            IP        = $ip
            Port      = $d["IpPort"]
            Servis    = $d["ServiceName"]
            EncAdi    = if($encNames[$encInt]){$encNames[$encInt]}else{"0x$([Convert]::ToString($encInt,16))"}
            EncInt    = $encInt
            Risk      = if($encRisk[$encInt]){$encRisk[$encInt]}else{"BILGI"}
            DC        = $ev.MachineName
        }
    } catch { $null }
}

# --- PARSE NTLMv1 (4624) ---
function Parse-NTLMv1($ev) {
    try {
        $p = $ev.Properties
        $authPkg = "$($p[10].Value)"
        $lmPkg   = "$($p[14].Value)"
        $keyLen  = "$($p[15].Value)"
        if (-not ($authPkg -like "*NTLM*" -and ($lmPkg -like "*V1*" -or $lmPkg -eq "LM" -or $keyLen -eq "8"))) { return $null }
        $ip = "$($p[18].Value)" -replace "::ffff:", "" -replace "^-$", ""
        [PSCustomObject]@{
            Tarih     = $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
            EvtID     = 4624
            Tur       = "NTLMv1"
            Kullanici = "$($p[5].Value)"
            IP        = $ip
            Port      = "$($p[19].Value)"
            Servis    = "$($p[17].Value)"
            EncAdi    = "NTLMv1/$lmPkg"
            Risk      = "KRITIK"
            DC        = $ev.MachineName
        }
    } catch { $null }
}

# ============================================================
# ANA PROGRAM
# ============================================================
Clear-Host
Write-Host ""
Write-Host "  ========================================" -ForegroundColor DarkCyan
Write-Host "   DC WEAK CRYPTO MONITOR  [READ ONLY]   " -ForegroundColor Cyan
Write-Host "  ========================================" -ForegroundColor DarkCyan
Write-Host ""

# 1) GUN SEC
$gunSecenekleri = @("Son 1 gun","Son 3 gun","Son 7 gun","Son 30 gun","Manuel gir")
$gunIdx = Show-Menu "Kac gunluk log?" $gunSecenekleri
$gunSayisi = switch ($gunIdx) {
    0 { 1 }; 1 { 3 }; 2 { 7 }; 3 { 30 }
    4 { [int](Read-Host "  Kac gun") }
}
$startDt = (Get-Date).AddDays(-$gunSayisi).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.000Z")

# 2) DC SEC
$dcList = Get-DCList
$dcOptions = @("Tumu (All DCs)") + $dcList
$dcIdx = Show-Menu "Hangi DC?" $dcOptions
$targets = if ($dcIdx -eq 0) { $dcList } else { @($dcList[$dcIdx - 1]) }

# 3) SIFRELEME METODU SEC
$encOptions = @(
    "RC4 (0x17/0x18)"
    "DES (0x01/0x03)"
    "RC4 + DES"
    "NTLMv1"
    "Hepsi (RC4 + DES + NTLMv1)"
)
$encIdx = Show-Menu "Hangi zayif sifreleme?" $encOptions

$doRC4  = $encIdx -in @(0,2,4)
$doDES  = $encIdx -in @(1,2,4)
$doNTLM = $encIdx -in @(3,4)

# Enc name/risk tablolari
$encNames = @{
    1="-DES-CBC-CRC"; 3="DES-CBC-MD5"
    23="RC4-HMAC(0x17)"; 24="RC4-HMAC-EXP(0x18)"
}
$encRisk = @{
    1="KRITIK"; 3="KRITIK"; 23="YUKSEK"; 24="KRITIK"
}

# Build XPath
$encFilters = @()
if ($doRC4) { $encFilters += "Data[@Name='TicketEncryptionType']='0x17'","Data[@Name='TicketEncryptionType']='0x18'" }
if ($doDES) { $encFilters += "Data[@Name='TicketEncryptionType']='0x1'","Data[@Name='TicketEncryptionType']='0x3'" }
$encXml = ($encFilters | ForEach-Object { "        $_" }) -join "`n      or`n"

$kerbQuery = ""
if ($doRC4 -or $doDES) {
    $kerbQuery = @"
<Query Id="0" Path="Security">
  <Select Path="Security">
    *[System[(EventID=4768 or EventID=4769) and TimeCreated[@SystemTime>='$startDt']]]
    and *[EventData[$encXml]]
  </Select>
</Query>
"@
}

$ntlmQuery = ""
if ($doNTLM) {
    $ntlmQuery = @"
<Query Id="1" Path="Security">
  <Select Path="Security">
    *[System[EventID=4624 and TimeCreated[@SystemTime>='$startDt']]]
    and *[EventData[Data[@Name='LogonType']='3']]
  </Select>
</Query>
"@
}

$xPath = "<QueryList>$kerbQuery$ntlmQuery</QueryList>"

# 4) TARA
Write-Host ""
Write-Host "  Tarama basliyor..." -ForegroundColor Yellow
Write-Host "  DC   : $($targets -join ', ')" -ForegroundColor DarkGray
Write-Host "  Sure : Son $gunSayisi gun" -ForegroundColor DarkGray
Write-Host ""

$results = [System.Collections.Generic.List[object]]::new()

foreach ($dc in $targets) {
    Write-Host "  >> $dc taraniyor..." -ForegroundColor DarkCyan
    $params = @{ FilterXml = $xPath; MaxEvents = 10000; ErrorAction = "Stop" }
    if ($dc -ne $env:COMPUTERNAME) { $params["ComputerName"] = $dc }
    try {
        $events = Get-WinEvent @params
        Write-Host "     $($events.Count) event bulundu, isleniyor..." -ForegroundColor DarkGray
        foreach ($ev in $events) {
            $r = $null
            if ($ev.Id -in @(4768,4769))      { $r = Parse-Kerb   $ev }
            elseif ($ev.Id -eq 4624 -and $doNTLM) { $r = Parse-NTLMv1 $ev }
            if ($r) { $results.Add($r) }
        }
    } catch {
        $msg = $_.Exception.Message
        if ($msg -match "No events") {
            Write-Host "     Kayit bulunamadi." -ForegroundColor DarkGray
        } else {
            Write-Host "     HATA: $msg" -ForegroundColor Red
        }
    }
}

# 5) SONUC
Write-Host ""
if ($results.Count -eq 0) {
    Write-Host "  Secilen kriterlerde zayif sifreleme bulunamadi." -ForegroundColor Green
    Write-Host ""
    exit
}

$sorted = $results | Sort-Object Tarih -Descending

$nKritik = ($sorted | Where-Object Risk -eq "KRITIK").Count
$nYuksek = ($sorted | Where-Object Risk -eq "YUKSEK").Count
$nRC4    = ($sorted | Where-Object { $_.EncInt -in @(23,24) }).Count
$nDES    = ($sorted | Where-Object { $_.EncInt -in @(1,3) }).Count
$nNTLM   = ($sorted | Where-Object Tur -eq "NTLMv1").Count

function Sep($char="-",$len=72,$col="DarkGray"){ Write-Host ("  " + $char*$len) -ForegroundColor $col }
function H($t,$col="Cyan"){ Write-Host "  $t" -ForegroundColor $col }

# ----------------------------------------------------------------
# 1) GENEL OZET
# ----------------------------------------------------------------
Sep "=" 72 "DarkCyan"
H "TARAMA RAPORU  -  $(Get-Date -Format 'dd.MM.yyyy HH:mm')" "Cyan"
H "Sure    : Son $gunSayisi gun   |   DC: $($targets -join ', ')" "DarkGray"
Sep "=" 72 "DarkCyan"
Write-Host ""

Write-Host "  Toplam Kayit : " -NoNewline -ForegroundColor Gray
Write-Host "$($results.Count)" -ForegroundColor White
Write-Host "  KRITIK       : " -NoNewline -ForegroundColor Gray
Write-Host "$nKritik" -ForegroundColor Red
Write-Host "  YUKSEK       : " -NoNewline -ForegroundColor Gray
Write-Host "$nYuksek" -ForegroundColor Yellow
Write-Host "  RC4          : " -NoNewline -ForegroundColor Gray
Write-Host "$nRC4" -ForegroundColor Yellow
Write-Host "  DES          : " -NoNewline -ForegroundColor Gray
Write-Host "$nDES" -ForegroundColor Red
Write-Host "  NTLMv1       : " -NoNewline -ForegroundColor Gray
Write-Host "$nNTLM" -ForegroundColor Red
Write-Host ""

# ----------------------------------------------------------------
# 2) KULLANICI BAZLI OZET
# ----------------------------------------------------------------
Sep "-" 72 "DarkGray"
H "KULLANICI BAZLI OZET (en cok zayif sifreleme kullanan)" "Cyan"
Sep "-" 72 "DarkGray"

$byUser = $sorted | Group-Object Kullanici | Sort-Object Count -Descending | Select-Object -First 20
foreach ($ug in $byUser) {
    $uRows   = $ug.Group
    $uKritik = ($uRows | Where-Object Risk -eq "KRITIK").Count
    $uRC4    = ($uRows | Where-Object { $_.EncInt -in @(23,24) }).Count
    $uDES    = ($uRows | Where-Object { $_.EncInt -in @(1,3) }).Count
    $uNTLM   = ($uRows | Where-Object Tur -eq "NTLMv1").Count
    $uIPs    = ($uRows | Select-Object -ExpandProperty IP -Unique | Where-Object { $_ -and $_ -ne "-" }) -join ", "
    $uDCs    = ($uRows | Select-Object -ExpandProperty DC  -Unique) -join ", "
    $uFirst  = ($uRows | Sort-Object Tarih | Select-Object -First 1).Tarih
    $uLast   = ($uRows | Sort-Object Tarih | Select-Object -Last  1).Tarih

    $riskCol = if ($uKritik -gt 0) { "Red" } else { "Yellow" }

    Write-Host ""
    Write-Host "  Kullanici : " -NoNewline -ForegroundColor Gray
    Write-Host "$($ug.Name)" -ForegroundColor White
    Write-Host "  Toplam    : " -NoNewline -ForegroundColor Gray
    Write-Host "$($ug.Count)" -NoNewline -ForegroundColor $riskCol
    Write-Host "  |  RC4: $uRC4  DES: $uDES  NTLMv1: $uNTLM  KRITIK: $uKritik" -ForegroundColor DarkGray
    Write-Host "  IP(ler)   : " -NoNewline -ForegroundColor Gray
    Write-Host "$(if($uIPs){$uIPs}else{'-'})" -ForegroundColor Yellow
    Write-Host "  DC        : " -NoNewline -ForegroundColor Gray
    Write-Host "$uDCs" -ForegroundColor DarkCyan
    Write-Host "  Aralik    : $uFirst  -->  $uLast" -ForegroundColor DarkGray
}
Write-Host ""

# ----------------------------------------------------------------
# 3) IP BAZLI OZET (tam liste)
# ----------------------------------------------------------------
Sep "-" 72 "DarkGray"
H "KAYNAK IP BAZLI OZET" "Cyan"
Sep "-" 72 "DarkGray"
Write-Host ""
Write-Host ("  " + "IP".PadRight(18) + "Istek".PadRight(8) + "RC4".PadRight(6) + "DES".PadRight(6) + "NTLMv1".PadRight(8) + "Kullanici(lar)") -ForegroundColor DarkGray
Write-Host ("  " + "-"*70) -ForegroundColor DarkGray

$byIP = $sorted | Where-Object { $_.IP -and $_.IP -ne "-" -and $_.IP -ne "" } |
    Group-Object IP | Sort-Object Count -Descending

foreach ($ig in $byIP) {
    $iRC4   = ($ig.Group | Where-Object { $_.EncInt -in @(23,24) }).Count
    $iDES   = ($ig.Group | Where-Object { $_.EncInt -in @(1,3)  }).Count
    $iNTLM  = ($ig.Group | Where-Object Tur -eq "NTLMv1").Count
    $iUsers = ($ig.Group | Select-Object -ExpandProperty Kullanici -Unique |
                Where-Object { $_ -and $_ -ne "-" }) -join ", "
    $iSvc   = ($ig.Group | Select-Object -ExpandProperty Servis -Unique |
                Where-Object { $_ -and $_ -ne "-" } | Select-Object -First 3) -join ", "
    $iFirst = ($ig.Group | Sort-Object Tarih | Select-Object -First 1).Tarih
    $iLast  = ($ig.Group | Sort-Object Tarih | Select-Object -Last  1).Tarih
    $iDC    = ($ig.Group | Select-Object -ExpandProperty DC -Unique) -join ", "

    $ipCol = if (($iRC4 + $iDES + $iNTLM) -gt 10) { "Red" } else { "Yellow" }

    Write-Host ""
    Write-Host "  Kaynak IP  : " -NoNewline -ForegroundColor Gray
    Write-Host "$($ig.Name)" -ForegroundColor $ipCol
    Write-Host "  Istek      : " -NoNewline -ForegroundColor Gray
    Write-Host "$($ig.Count)" -NoNewline -ForegroundColor White
    Write-Host "  |  RC4: $iRC4  DES: $iDES  NTLMv1: $iNTLM" -ForegroundColor DarkGray
    Write-Host "  Kullanici  : " -NoNewline -ForegroundColor Gray
    Write-Host "$iUsers" -ForegroundColor White
    if ($iSvc) {
    Write-Host "  Servis     : " -NoNewline -ForegroundColor Gray
    Write-Host "$iSvc" -ForegroundColor DarkCyan
    }
    Write-Host "  Hedef DC   : " -NoNewline -ForegroundColor Gray
    Write-Host "$iDC" -ForegroundColor DarkCyan
    Write-Host "  Aralik     : $iFirst  -->  $iLast" -ForegroundColor DarkGray
}
Write-Host ""

# ----------------------------------------------------------------
# 4) DETAY LOG (son 50 kayit)
# ----------------------------------------------------------------
Sep "-" 72 "DarkGray"
H "DETAY LOG (en son 50 kayit)" "Cyan"
Sep "-" 72 "DarkGray"
Write-Host ""
Write-Host ("  " + "Tarih".PadRight(20) + "Tur".PadRight(8) + "Kullanici".PadRight(22) + "Kaynak IP".PadRight(18) + "Port".PadRight(7) + "Sifreleme".PadRight(22) + "Risk".PadRight(9) + "Servis") -ForegroundColor DarkGray
Write-Host ("  " + "-"*110) -ForegroundColor DarkGray

$sorted | Select-Object -First 50 | ForEach-Object {
    $rCol = switch ($_.Risk) {
        "KRITIK" { "Red" }
        "YUKSEK" { "Yellow" }
        default  { "DarkGray" }
    }
    $ipCol = if ($_.IP -and $_.IP -ne "-") { "Yellow" } else { "DarkGray" }
    Write-Host "  $($_.Tarih) " -NoNewline -ForegroundColor DarkGray
    Write-Host "$($_.Tur.PadRight(8))"                     -NoNewline -ForegroundColor Cyan
    Write-Host "$($_.Kullanici.PadRight(22))"               -NoNewline -ForegroundColor White
    Write-Host "$($_.IP.PadRight(18))"                      -NoNewline -ForegroundColor $ipCol
    Write-Host "$($_.Port.PadRight(7))"                     -NoNewline -ForegroundColor DarkGray
    Write-Host "$($_.EncAdi.PadRight(22))"                  -NoNewline -ForegroundColor DarkYellow
    Write-Host "[$($_.Risk.PadRight(7))]"                   -NoNewline -ForegroundColor $rCol
    Write-Host "  $($_.Servis)"                                        -ForegroundColor DarkGray
}

if ($sorted.Count -gt 50) {
    Write-Host ""
    H "... ve $($sorted.Count - 50) kayit daha (CSV'ye aktar)" "DarkGray"
}
Write-Host ""

# ----------------------------------------------------------------
# 5) CSV
# ----------------------------------------------------------------
Sep "=" 72 "DarkCyan"
$saveCsv = Read-Host "  CSV olarak kaydet? (E/H)"
if ($saveCsv -match "^[Ee]") {
    $path = "WeakCrypto_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
    $sorted | Select-Object Tarih,EvtID,Tur,Kullanici,IP,Port,Servis,EncAdi,Risk,DC |
        Export-Csv -Path $path -NoTypeInformation -Encoding UTF8
    Write-Host "  Kaydedildi: $path" -ForegroundColor Green
}
Write-Host ""
