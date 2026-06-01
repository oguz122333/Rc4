# Rc4


# DC Weak Crypto Monitor

PowerShell script to detect weak encryption usage (RC4, DES, NTLMv1)
on Domain Controllers by reading Windows Security Event Logs.
READ ONLY - makes no changes to any system or configuration.

-----

## Requirements

- PowerShell 5.1 or later
- Must be run directly on a Domain Controller
- Account must be member of one of the following:
 - Domain Admins
 - Event Log Readers (local on DC)
- Windows Security Audit Policy must have the following enabled:
 - Audit Kerberos Authentication Service (4768, 4769)
 - Audit Logon Events (4624) - required for NTLMv1 detection

-----

## How to Run

Open PowerShell on the DC and run:

```
Set-ExecutionPolicy -Scope Process Bypass
.\DC-WeakCrypto-Monitor.ps1
```

The script will ask three questions interactively:

```
[1] How many days back to scan?
   [1] Last 1 day
   [2] Last 3 days
   [3] Last 7 days
   [4] Last 30 days
   [5] Enter manually

[2] Which DC?
   [1] All DCs
   [2] DC01.domain.local
   [3] DC02.domain.local
   ...

[3] Which weak encryption to look for?
   [1] RC4 (0x17/0x18)
   [2] DES (0x01/0x03)
   [3] RC4 + DES
   [4] NTLMv1
   [5] All (RC4 + DES + NTLMv1)
```

-----

## Detected Event IDs

|Event ID|Description                      |Used For        |
|--------|---------------------------------|----------------|
|4768    |Kerberos TGT request (AS-REQ)    |RC4 / DES       |
|4769    |Kerberos service ticket (TGS-REQ)|RC4 / DES       |
|4624    |Successful logon                 |NTLMv1 detection|

-----

## Encryption Types

|Hex |Decimal|Name         |Risk  |
|----|-------|-------------|------|
|0x01|1      |DES-CBC-CRC  |KRITIK|
|0x03|3      |DES-CBC-MD5  |KRITIK|
|0x17|23     |RC4-HMAC     |YUKSEK|
|0x18|24     |RC4-HMAC-EXP |KRITIK|
|0x12|18     |AES256 (safe)|-     |
|0x11|17     |AES128 (safe)|-     |

-----

## Report Output

The script produces four sections after scanning:

1. General Summary
- Total records, KRITIK/YUKSEK counts, RC4/DES/NTLMv1 breakdown
1. Per-User Summary (top 20)
- Username, request count, source IPs, date range, target DC
1. Per-Source-IP Summary
- Source IP, request count, associated users, services, target DC
- Useful for identifying SQL cluster nodes or legacy clients
1. Detail Log (last 50 records)
- Date/Time, Type, Username, Source IP, Port, Encryption, Risk, Service

At the end the script asks whether to save results as CSV.

-----

## CSV Export

CSV is saved to the current directory:

```
WeakCrypto_20260522_143055.csv
```

Columns: Tarih, EvtID, Tur, Kullanici, IP, Port, Servis, EncAdi, Risk, DC

-----



## Notes

- The script uses XML FilterXPath for fast event log queries.
 Only matching events are returned by the Windows Event Log engine.
 It does NOT load all events and filter in PowerShell.
- Maximum 10000 events per DC per scan. Adjust in script if needed.
- msDS-SupportedEncryptionTypes = 0 on normal user accounts is not
 a problem. It only causes RC4 fallback on accounts with SPNs.
- gMSA accounts automatically get AES256 and are not affected.
