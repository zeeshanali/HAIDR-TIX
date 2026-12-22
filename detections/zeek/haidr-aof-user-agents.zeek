##! HAIDR-TIX: raise a notice when an HTTP request carries a user-agent prefix
##! published for an agentic offensive framework. Alert-only; it never blocks.
##! HAIDR-TIX: https://tix.haidr.net - part of the HAIDR ecosystem: https://haidr.net (Apache-2.0)
##!
##! Load with:  @load ./haidr-aof-user-agents.zeek
##! Extend locally:  redef HAIDR_AOF::ua_prefixes += { "example-tool/" };
##! User agents are spoofable: treat a notice as a lead, not proof.

module HAIDR_AOF;

export {
	redef enum Notice::Type += {
		## An HTTP request carried a user-agent prefix associated with an
		## agentic offensive framework.
		User_Agent_Prefix,
	};

	## Lower-case user-agent prefixes to match at the start of the header.
	option ua_prefixes: set[string] = {
		"artex-enrich/",
		"norma/",
	};
}

event http_header(c: connection, is_orig: bool, original_name: string, name: string, value: string)
	{
	if ( ! is_orig || name != "USER-AGENT" )
		return;

	local ua = to_lower(value);
	for ( p in ua_prefixes )
		{
		if ( |ua| >= |p| && sub_bytes(ua, 1, |p|) == p )
			{
			NOTICE([$note=User_Agent_Prefix,
			        $msg=fmt("HAIDR-TIX: agentic framework user-agent prefix %s", p),
			        $sub=value,
			        $conn=c,
			        $identifier=cat(c$id$orig_h, p),
			        $suppress_for=1hr]);
			break;
			}
		}
	}
