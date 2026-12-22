rule Upstream_Test_Marker
{
    meta:
        description = "Synthetic upstream YARA rule"
        author = "test"
        reference = "https://example.org/"
    strings:
        $a = "UPSTREAM-TEST-MARKER"
    condition:
        $a
}
