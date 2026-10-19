#!/usr/bin/env python3
"""Offline tests for device_labels. No scapy/network needed."""
import device_labels as dl

passed = failed = 0
def check(name, cond):
    global passed, failed
    if cond: passed += 1; print(f"  ok   {name}")
    else:    failed += 1; print(f"  FAIL {name}")

check("hostname iPad wins",       dl.classify_device("be:90:8c:ac:2d:89", "", "Kikis-iPad") == "Apple iPad")
check("hostname webos -> LG TV",  dl.classify_device("0e:a9:dc:b1:17:92", "", "LG-webOSTV") == "LG TV")
check("hostname token tv -> TV",  dl.classify_device("2a:17:58:75:eb:4b", "", "living-room-tv") == "TV")
check("hostname iphone",          dl.classify_device("be:90:8c:ac:2d:89", "", "Sarahs-iPhone") == "iPhone")
check("hostname android",         dl.classify_device("26:74:4e:20:3c:0a", "", "android-abc123") == "Android")
check("randomized ignores Apple OUI", dl.classify_device("be:90:8c:ac:2d:89", "Apple, Inc.") == "private MAC (phone/laptop)")
check("no host falls back",       dl.classify_device("be:90:8c:ac:2d:89", "", "") == "private MAC (phone/laptop)")
check("host tv-substring safe",   dl.classify_device("64:d2:c4:bb:5d:dc", "Apple, Inc.", "atvirtualbox").startswith("Apple"))
check("PS5 OUI -> PlayStation",   dl.classify_device("90:47:48:aa:15:72", "90:47:48:aa:15:72") == "PlayStation")
check("PS4 OUI -> PlayStation",   dl.classify_device("bc:60:a7:00:00:01", "") == "PlayStation")

check("Apple -> apple label",     dl.classify_device("64:d2:c4:bb:5d:dc", "Apple, Inc.").startswith("Apple"))
check("Samsung label",            "Samsung" in dl.classify_device("00:00:00:00:00:01", "Samsung Electronics"))
check("Roku -> TV",               "TV" in dl.classify_device("00:00:00:00:00:02", "Roku, Inc"))
check("LG -> TV",                 "TV" in dl.classify_device("00:00:00:00:00:03", "LG Electronics"))
check("Xiaomi -> Android",        "Android" in dl.classify_device("00:00:00:00:00:04", "Xiaomi Communications"))
check("Espressif -> IoT",         "IoT" in dl.classify_device("00:00:00:00:00:05", "Espressif Inc."))
check("Netgear -> Router",        "Router" in dl.classify_device("00:00:00:00:00:06", "Netgear"))
check("Foxconn -> PC",            "PC" in dl.classify_device("d8:80:83:fa:8e:88", "Cloud Network Technology Singapore Pte. Ltd."))

check("unknown vendor passthru",  dl.classify_device("00:00:00:00:00:07", "Weird Corp") == "Weird Corp")

check("randomized -> phone/laptop", dl.classify_device("be:90:8c:ac:2d:89", "be:90:8c:ac:2d:89") == "private MAC (phone/laptop)")
check("global+no vendor -> unknown", dl.classify_device("a0:8a:06:3d:b6:35", "a0:8a:06:3d:b6:35") == "unknown")

check("be.. is randomized",       dl.is_randomized("be:90:8c:ac:2d:89") is True)
check("90.. not randomized",      dl.is_randomized("90:47:48:aa:15:72") is False)
check("0e.. is randomized",       dl.is_randomized("0e:a9:dc:b1:17:92") is True)
check("64.. not randomized",      dl.is_randomized("64:d2:c4:bb:5d:dc") is False)

print(f"\n{passed} passed, {failed} failed")
raise SystemExit(1 if failed else 0)
