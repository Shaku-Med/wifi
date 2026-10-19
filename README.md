# WiFi Device Dropper

A small toolkit for scanning your own LAN and (if you really mean it) kicking devices off it with ARP spoofing. GUI plus a couple of CLI scripts. Authorized testing on networks you own or have permission to poke. That’s it.

It worked the same on Windows for a long time. Linux is pickier about raw packets, which is why Fedora can look “broken” even when the WiFi is fine.

## What you need

- Python 3
- [scapy](https://scapy.net) (`python3 -m pip install --user scapy`)
- On Windows: [Npcap](https://npcap.com)
- On Linux: root **only** when you want to drop devices, not just scan

Install scapy as your normal user. Don’t `sudo pip install` it.

## GUI (the usual way)

From this folder:

```bash
python3 gui.py
```

Put in your subnet (`192.168.1.0/24` or whatever) and gateway, hit **Scan**, pick devices, **Drop Selected** if that’s what you’re doing.

On Linux, scan does **not** need sudo. If raw ARP isn’t allowed, it falls back to pinging the subnet and reading the kernel neighbor table (`ip neigh`). Slower than a real ARP sweep, but it actually works without root.

Dropping still needs to send raw Ethernet frames. Linux will refuse that as a normal user. If you try, the GUI tells you.

### Linux: don’t use plain sudo

`sudo python3 gui.py` runs as root, so Python looks in *root’s* package path, not yours. Scapy lives in `~/.local/...`, so you get the delightful lie:

```text
[-] scapy is not installed. Run: pip install scapy
```

even though `python3 -c "import scapy"` is fine.

Keep your user packages:

```bash
sudo -E python3 gui.py
```

Windows usually doesn’t care because Npcap already lets Scapy talk to the NIC.

## Terminal instead of the GUI

Scan / PlayStation detect:

```bash
python3 ps_kicker.py detect 192.168.1.0/24
```

Kick PlayStations (same sudo-E rule on Linux):

```bash
sudo -E python3 ps_kicker.py kick 192.168.1.0/24 192.168.1.1
```

Pick anything on the subnet interactively:

```bash
python3 pick_and_drop.py 192.168.1.0/24 192.168.1.1
```

Background daemon (keeps dropping after you close the window):

```bash
python3 dropd.py start 192.168.1.0/24 192.168.1.1 192.168.1.50
python3 dropd.py status
python3 dropd.py stop
```

Stop passcode in the GUI / interactive CLI is `165222`. That’s on purpose.

## Drop is running but the device stays online

Phones, TVs, consoles — a lot of them keep working on **IPv6** if you only break IPv4. Drop poisons both, and only for the device you picked.

Still needs `sudo -E python3 gui.py`. If the log says `Drop send failed`, the packets never left the machine.

Give it a few seconds. If it never dies, the AP may be ignoring spoofed frames (some mesh/ISP routers do).

## “Operation not permitted”

That’s Linux, not your router. Raw ARP needs `CAP_NET_RAW` (root). Scan should recover on its own now. Drop still needs `sudo -E`.

## Tests

No network required:

```bash
python3 test_ps_kicker.py
python3 test_device_labels.py
python3 test_pick_and_drop.py
```

## Files

| File | What it is |
| --- | --- |
| `gui.py` | Desktop UI |
| `ps_kicker.py` | Scan, ARP poison/restore, PlayStation matching |
| `pick_and_drop.py` | Same idea in the terminal |
| `dropd.py` | Background drop |
| `device_labels.py` | Guess phone / TV / console from MAC + hostname |

Only use this on a network you’re allowed to mess with. ARP spoofing will knock people offline and some networks will notice.
