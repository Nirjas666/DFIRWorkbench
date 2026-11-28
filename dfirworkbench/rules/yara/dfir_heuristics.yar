/*
  DFIRWorkbench built-in YARA rules.
  These are GENERIC HEURISTICS written for triage (meta kind = "heuristic"), not malware family
  signatures. A hit means "worth a closer look", never "confirmed malware".
  Add vetted signature sets with: analyze <evidence> malware.yara --opt rules_dir=<folder>
*/

rule DFIR_PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell that downloads and executes remote content in memory"
        severity = "high"
        confidence = "medium"
        kind = "heuristic"
        attack = "T1059.001 T1105"
        author = "DFIRWorkbench"
    strings:
        $dl1 = "DownloadString" ascii wide nocase
        $dl2 = "DownloadData" ascii wide nocase
        $wc  = "Net.WebClient" ascii wide nocase
        $iex1 = "IEX" ascii wide
        $iex2 = "Invoke-Expression" ascii wide nocase
    condition:
        filesize < 20MB and (1 of ($dl*)) and ($wc or 1 of ($iex*))
}

rule DFIR_PowerShell_EncodedCommand
{
    meta:
        description = "PowerShell launched with a long Base64 -EncodedCommand argument"
        severity = "medium"
        confidence = "medium"
        kind = "heuristic"
        attack = "T1059.001 T1027"
        author = "DFIRWorkbench"
    strings:
        $re = /powershell(\.exe)?["']?\s[^\r\n]{0,80}\s-(e|en|enc|encodedcommand)\s+[A-Za-z0-9+\/=]{40,}/ nocase ascii wide
    condition:
        $re
}

rule DFIR_PE_Process_Injection_Imports
{
    meta:
        description = "Windows executable referencing the classic remote-thread injection API trio"
        severity = "medium"
        confidence = "low"
        kind = "heuristic"
        attack = "T1055"
        author = "DFIRWorkbench"
    strings:
        $a = "VirtualAllocEx" ascii
        $b = "WriteProcessMemory" ascii
        $c = "CreateRemoteThread" ascii
    condition:
        uint16(0) == 0x5A4D and all of them
}

rule DFIR_UPX_Packed_PE
{
    meta:
        description = "Executable packed with UPX (packing is common for both legitimate and malicious software)"
        severity = "low"
        confidence = "high"
        kind = "heuristic"
        attack = "T1027.002"
        author = "DFIRWorkbench"
    strings:
        $s0 = "UPX0" ascii
        $s1 = "UPX1" ascii
    condition:
        uint16(0) == 0x5A4D and all of them
}

rule DFIR_Unix_Reverse_Shell
{
    meta:
        description = "Script or binary containing an interactive shell redirected to a TCP socket"
        severity = "high"
        confidence = "medium"
        kind = "heuristic"
        attack = "T1059.004"
        author = "DFIRWorkbench"
    strings:
        $tcp = /\/dev\/tcp\/[0-9]{1,3}(\.[0-9]{1,3}){3}\/[0-9]{1,5}/ ascii
        $i1 = "bash -i" ascii
        $i2 = "sh -i" ascii
        $nc = /\bnc(at)?\s+[^\n]{0,60}\s-e\s+\/bin\/(ba)?sh/ ascii
    condition:
        ($tcp and 1 of ($i*)) or $nc
}

rule DFIR_PHP_Webshell_Eval
{
    meta:
        description = "PHP that evaluates request data or decoded blobs (typical web shell construction)"
        severity = "high"
        confidence = "medium"
        kind = "heuristic"
        attack = "T1505.003"
        author = "DFIRWorkbench"
    strings:
        $php = "<?php" nocase
        $eval = /\b(eval|assert)\s*\(/ nocase
        $in1 = "$_POST" nocase
        $in2 = "$_REQUEST" nocase
        $in3 = "base64_decode(" nocase
        $in4 = "gzinflate(" nocase
    condition:
        $php and $eval and 1 of ($in*)
}

rule DFIR_Office_VBA_AutoExec
{
    meta:
        description = "Legacy Office document with a VBA project and an auto-executing macro entry point"
        severity = "medium"
        confidence = "medium"
        kind = "heuristic"
        attack = "T1204.002"
        author = "DFIRWorkbench"
    strings:
        $vba = "_VBA_PROJECT" ascii wide
        $a1 = "AutoOpen" ascii wide nocase
        $a2 = "Document_Open" ascii wide nocase
        $a3 = "Workbook_Open" ascii wide nocase
    condition:
        uint32(0) == 0xE011CFD0 and $vba and 1 of ($a*)
}

rule DFIR_Synthetic_Test_Marker
{
    meta:
        description = "Marker string used only by DFIRWorkbench's synthetic test fixtures"
        severity = "info"
        confidence = "high"
        kind = "test"
        author = "DFIRWorkbench"
    strings:
        $m = "DFIRWORKBENCH-SYNTHETIC-TEST-MARKER" ascii wide
    condition:
        $m
}
