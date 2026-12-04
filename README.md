# Building Shield — prototype v0.1

A passive security monitor for building control networks: heating, cooling,
lighting and access controllers that use **BACnet/IP**, the most common
building-automation protocol.

It answers three questions for a building owner:

1. **What controllers are on my network?** It builds an inventory from the
   "I am here" announcements controllers send.
2. **Is anyone changing settings?** It flags every setting change, and raises
   the alarm when a change comes from an unknown computer or happens at night.
3. **Is anyone doing something dangerous?** It alerts on controller restarts,
   disabled communication, file or program uploads, and created or deleted
   objects.

## Safety rules (read first)

- **It only listens.** It never sends a packet, logs in, or changes anything.
- **Use it only on networks you own or have written permission to monitor.**
  Monitoring someone else's network without permission can be illegal, even
  when you're only listening.
- Never test against a real building's controllers by sending commands to them.

## Files

| File | What it does |
| --- | --- |
| `bacnet.py` | Decodes BACnet/IP messages (read-only) |
| `shield.py` | The monitor: reads capture files or listens live, keeps the inventory, raises alerts, writes the report |
| `make_test_capture.py` | Creates fake captures: a normal day and a simulated night-time intrusion |
| `config.json` | Created on first run. Holds the building name, trusted computers and business hours |

Only standard Python 3 is needed. There's nothing to install.

## Try it with fake data

```bash
python3 make_test_capture.py
python3 shield.py status                                     # creates config.json
# edit config.json: set "trusted_sources": ["10.0.5.10"]
python3 shield.py pcap test_data/day1_normal.pcap --learn    # learn what's normal
python3 shield.py pcap test_data/day2_attack.pcap            # catch the intrusion
python3 shield.py report                                     # open report.html
```

Expected result: 1 medium alert (an unknown controller appeared) and 4 high
alerts (a setpoint changed, equipment put out of service, communication
disabled, and a controller restarted, all from an unknown laptop at 2 a.m.).

## Use it on a real building (with permission)

**Option 1: capture file (recommended, sees everything)**
1. Ask the building's IT staff to set up a *mirror port* (also called a SPAN
   port) on the switch the controllers connect to.
2. Plug a laptop or Raspberry Pi into it and record traffic:
   `sudo tcpdump -i eth0 -w building.pcap udp port 47808`
3. Run `python3 shield.py pcap building.pcap --learn` the first time, then
   without `--learn` on later captures.

**Option 2: live listening (easy, sees less)**
`python3 shield.py listen` receives broadcasts, such as controller
announcements, and traffic sent to this computer. It's good for building an
inventory, but it won't see most setting changes between other machines.

## Keeping buildings separate

Each building needs its own memory (controller list and alerts). Put
`--state FOLDER` before the command:

```bash
python3 shield.py --state school pcap school.pcap --learn
python3 shield.py --state school report
```

## Malformed messages

Messages that start like BACnet but are broken or cut short are counted as
**malformed**. The first one from each sender raises an `info` alert, because
on a real network it can mean a faulty device or someone probing for
weaknesses.

## Known limits of v0.1

- BACnet/IP over IPv4 only. No BACnet MS/TP (serial), Modbus or vendor cloud portals yet.
- Tested on generated packets and one real capture (bacnet-stack-services.cap:
  82 of 87 messages decoded; the other 5 are genuinely malformed). Test more
  real captures from kargs.net/captures before relying on it.
- Alerts appear in the terminal and the report. There's no email or text yet.

## Roadmap

1. **Validate on real captures.** Fix any decoding gaps.
2. **Alerts that reach people:** email or SMS for high-severity events.
3. **Exposure checker:** a free web tool that tells an owner whether their
   building controllers are visible from the internet.
4. **Small appliance:** a Raspberry Pi image that runs this 24/7 and uploads a
   daily summary to a web dashboard.
5. **Pilot:** 3–5 friendly buildings (a church, a small school, an office),
   with written permission.
