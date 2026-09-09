#!/usr/bin/env python3
"""Offline tests for pick_and_drop selection parsing. No scapy/network needed."""
from pick_and_drop import parse_selection as ps

passed = failed = 0

def check(name, cond):
    global passed, failed
    if cond: passed += 1; print(f"  ok   {name}")
    else:    failed += 1; print(f"  FAIL {name}")

check("single index",        ps("2", 5) == [2])
check("comma list",          ps("1,3,5", 5) == [1, 3, 5])
check("range 1-4",           ps("1-4", 5) == [1, 2, 3, 4])
check("range reversed 4-1",  ps("4-1", 5) == [1, 2, 3, 4])
check("range + commas",      ps("1-2,4", 5) == [1, 2, 4])
check("range clamped",       ps("3-99", 5) == [3, 4, 5])
check("range dedup overlap", ps("1-3,2,3", 5) == [1, 2, 3])
check("spaces tolerated",    ps(" 1 , 4 ", 5) == [1, 4])
check("all -> full range",   ps("all", 3) == [1, 2, 3])
check("ALL case-insensitive",ps("ALL", 2) == [1, 2])
check("dedup",               ps("2,2,2", 5) == [2])
check("out-of-range dropped",ps("9", 5) == [])
check("mixed valid/invalid", ps("1,foo,4,99", 5) == [1, 4])
check("zero rejected",       ps("0", 5) == [])
check("empty -> nothing",    ps("", 5) == [])
check("unsorted -> sorted",  ps("5,1,3", 5) == [1, 3, 5])
check("negative-ish junk",   ps("-1", 5) == [])

print(f"\n{passed} passed, {failed} failed")
raise SystemExit(1 if failed else 0)
