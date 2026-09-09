#!/usr/bin/env python3
"""Offline tests for ps_kicker: detection logic, input validation, CLI parsing.
No scapy or network access required."""
import ps_kicker as k

passed = failed = 0

def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok   {name}")
    else:
        failed += 1
        print(f"  FAIL {name}")

check("PS4 MAC detected",        k.is_playstation("bc:60:a7:11:22:33"))
check("PS5 90:47:48 detected",   k.is_playstation("90:47:48:aa:15:72"))
check("PS uppercase detected",   k.is_playstation("FC:0F:E6:AA:BB:CC"))
check("PS with extra octets",    k.is_playstation("70:9e:29:00:00:01"))
check("random MAC rejected",     not k.is_playstation("de:ad:be:ef:00:01"))
check("Apple MAC rejected",      not k.is_playstation("a4:83:e7:12:34:56"))
check("oui_of normalizes case",  k.oui_of("BC:60:A7:11:22:33") == "bc:60:a7")

check("vendor 'Sony' matches",       k.looks_like_playstation("de:ad:be:ef:00:01", "Sony Interactive Ent"))
check("vendor 'PlayStation' matches",k.looks_like_playstation("de:ad:be:ef:00:02", "PlayStation"))
check("known OUI matches w/o vendor",k.looks_like_playstation("bc:60:a7:00:00:01", ""))
check("unknown OUI + vendor no match",not k.looks_like_playstation("de:ad:be:ef:00:03", "Netgear"))
check("empty vendor + random no match",not k.looks_like_playstation("de:ad:be:ef:00:04", ""))
check("lookup_vendor never throws",  isinstance(k.lookup_vendor("bc:60:a7:00:00:01"), str))

for bad in ["not-a-mac", "bc:60:a7", "bc-60-a7-11-22-33", "zz:60:a7:11:22:33"]:
    try:
        k.oui_of(bad); check(f"bad MAC {bad!r} raises", False)
    except ValueError:
        check(f"bad MAC {bad!r} raises", True)

check("valid /24 accepted",      k.validate_cidr("192.168.1.0/24") == "192.168.1.0/24")
check("single host cidr ok",     k.validate_cidr("10.0.0.5/32") == "10.0.0.5/32")
check("valid ip accepted",       k.validate_ip("192.168.1.1") == "192.168.1.1")
for bad in ["999.1.1.0/24", "192.168.1.0/33", "not-a-net"]:
    try:
        k.validate_cidr(bad); check(f"bad cidr {bad!r} raises", False)
    except ValueError:
        check(f"bad cidr {bad!r} raises", True)

check("no args -> usage exit 1",       k.main(["ps_kicker.py"]) == 1)
check("bad mode -> usage exit 1",      k.main(["ps_kicker.py", "boom", "192.168.1.0/24"]) == 1)
check("kick without gateway -> 1",     k.main(["ps_kicker.py", "kick", "192.168.1.0/24"]) == 1)
check("bad cidr -> 1",                 k.main(["ps_kicker.py", "detect", "not-a-net"]) == 1)
check("kick bad gateway ip -> 1",      k.main(["ps_kicker.py", "kick", "192.168.1.0/24", "999.9.9.9"]) == 1)

print(f"\n{passed} passed, {failed} failed")
raise SystemExit(1 if failed else 0)
