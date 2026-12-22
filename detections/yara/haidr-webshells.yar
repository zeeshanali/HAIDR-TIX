/*
    HAIDR-TIX web shell heuristics (https://tix.haidr.net), part of the HAIDR ecosystem (https://haidr.net)
    Licence: Apache-2.0. Status: experimental (structural validation and synthetic samples only).
    These rules flag small server-side scripts that pass request input straight into code
    execution. Scan web roots and upload directories; review every hit before acting.
*/

rule HAIDR_Webshell_PHP_Request_Eval
{
    meta:
        description = "Small PHP file passing request input to eval/assert/system-style sinks"
        author = "HAIDR-TIX contributors"
        reference = "https://tix.haidr.net"
        date = "2026-12-22"
        status = "experimental"
    strings:
        $php = "<?php" nocase
        $in1 = "$_POST[" nocase
        $in2 = "$_GET[" nocase
        $in3 = "$_REQUEST[" nocase
        $in4 = "$_COOKIE[" nocase
        $in5 = "php://input" nocase
        $sink1 = /\b(eval|assert|system|passthru|shell_exec|exec|popen|proc_open)\s*\(\s*(base64_decode\s*\(\s*)?\$_(POST|GET|REQUEST|COOKIE)/ nocase
        $sink2 = /\b(eval|assert)\s*\(\s*(gzinflate|str_rot13|base64_decode)\s*\(/ nocase
    condition:
        filesize < 64KB and $php and any of ($in*) and any of ($sink*)
}

rule HAIDR_Webshell_JSP_Runtime_Exec
{
    meta:
        description = "Small JSP file executing a request parameter with Runtime.exec or ProcessBuilder"
        author = "HAIDR-TIX contributors"
        reference = "https://tix.haidr.net"
        date = "2026-12-22"
        status = "experimental"
    strings:
        $jsp1 = "<%" ascii
        $req = "request.getParameter(" ascii
        $exec1 = /Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter/ ascii
        $exec2 = /new\s+ProcessBuilder\s*\(.{0,80}request\.getParameter/ ascii
    condition:
        filesize < 64KB and $jsp1 and $req and any of ($exec*)
}

rule HAIDR_Webshell_ASPX_Process_Start
{
    meta:
        description = "Small ASP.NET page starting a process with request-controlled arguments"
        author = "HAIDR-TIX contributors"
        reference = "https://tix.haidr.net"
        date = "2026-12-22"
        status = "experimental"
    strings:
        $page = "<%@" ascii nocase
        $start = "Process.Start" ascii nocase
        $psi = "ProcessStartInfo" ascii nocase
        $req1 = "Request.Form[" ascii nocase
        $req2 = "Request.QueryString[" ascii nocase
        $req3 = "Request[" ascii nocase
        $shell1 = "cmd.exe" ascii nocase
        $shell2 = "powershell" ascii nocase
    condition:
        filesize < 64KB and $page and ($start or $psi) and any of ($req*) and any of ($shell*)
}
