---
title: "Poking at My 2013 LG Smart TV for Fun"
date: 2026-12-29 17:16:00 +0400
categories: [Security Research, IoT]
tags: [iot, smart-tv, lg, netcast, nmap, upnp, enumeration]
description: I scanned my own TV, found seven open ports, and tried to work out what someone on my Wi-Fi could do with them.
toc: true
comments: true
---

I had some free time and an old LG TV on my home network, so I pointed nmap at it. I wanted to know what it was running, who could talk to it, and whether any of that could lead to a takeover.

Short version: I didn't get root. I did find a media service that answers anyone without a login, a web server from 2010, and a few leads for next time.

> This is my own TV on my own network. Only test devices you own or have permission to test.
{: .prompt-warning }

## The first scan

I started with everything at once:

```bash
nmap 192.168.1.109 -sS -sU -v -p-
```

The first open TCP ports showed up quickly:

```text
Discovered open port 8080/tcp on 192.168.1.109
Discovered open port 59719/tcp on 192.168.1.109
Discovered open port 8060/tcp on 192.168.1.109
```

Scanning all 65,535 UDP ports was a bad idea, though. Devices often limit how fast they reply to closed UDP ports, so a scan like that can take hours. Something like `--top-ports 100` is a better start for UDP.

## My first guess was wrong

Port 8060 is well known as the Roku remote-control API, so I assumed this was a Roku device. That's easy to check:

```bash
curl -si http://192.168.1.109:8060/query/device-info
```

```text
HTTP/1.1 404 Not Found
Server: lighttpd/1.4.28
```

It wasn't a Roku, just an old lighttpd server on the same port. Port 8080 gave the real answer in one header:

```bash
curl -si http://192.168.1.109:8080/
```

```text
HTTP/1.1 404 Not Found
SERVER: Linux/3.0.13 UDAP/1.0 42LA7400-TC/04.28.18
```

That's the kernel version, the exact model and the firmware version, all from a 404 page. The TV is an **LG 42LA7400-TC** from 2013. It runs NetCast 4.0, the platform LG used before webOS.

A port number is only a hint. The banner told me far more.

## Letting the TV introduce itself

Smart TVs want to be found by phones and laptops, so I used that. SSDP, the discovery part of UPnP, works by sending this over UDP to port 1900:

```text
M-SEARCH * HTTP/1.1
HOST: 239.255.255.250:1900
MAN: "ssdp:discover"
MX: 2
ST: ssdp:all
```

The TV answered with a port I hadn't seen yet:

```text
HTTP/1.1 200 OK
Location: http://192.168.1.109:1418/
Server: Linux/i686 UPnP/1.0 DLNADOC/1.50 Platinum/1.0.3.0
```

Port 59719 did something similar. Its `/dd.xml` file is a device description for DIAL, the protocol phones use to launch apps on a TV, and one of its headers pointed to another port:

```text
Application-URL: http://192.168.1.109:57515/apps/
```

A full TCP scan then turned up two more, for seven in total:

| Port | Service |
|---|---|
| 1418 | UPnP/DLNA media player |
| 2019 | Probably another DLNA media service (`Neptune/1.1.3`) |
| 8060 | lighttpd 1.4.28 |
| 8080 | LG's remote-control API (UDAP/ROAP) |
| 9955 | Unknown, closes the connection without answering HTTP |
| 57515 | DIAL app control |
| 59719 | DIAL device description |

The high ports may be different after a reboot.

## What can someone on my Wi-Fi do?

I kept my tests read-only, so I didn't change the volume, open anything or close anything.

### The remote-control API held up

LG's API on port 8080 can press keys and change channels, so I tried it first:

```bash
curl -si -A 'UDAP/2.0' 'http://192.168.1.109:8080/udap/api/data?target=volume_info'
```

```text
HTTP/1.1 401 Unauthorized
```

The current channel and the channel list returned the same error. You have to pair with the TV before it tells you anything useful.

### The media player didn't ask for anything

The UPnP service on port 1418 offers the same kind of information, but with no pairing at all. First I read the device ID from its description page, then I asked for the volume:

```bash
TV=192.168.1.109
ID=$(curl -s "http://$TV:1418/" | sed -n 's:.*<UDN>uuid\:\([^<]*\)</UDN>.*:\1:p')

curl -s "http://$TV:1418/RenderingControl/$ID/control.xml" \
  -H 'Content-Type: text/xml; charset="utf-8"' \
  -H 'SOAPACTION: "urn:schemas-upnp-org:service:RenderingControl:1#GetVolume"' \
  --data '<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
  <s:Body>
    <u:GetVolume xmlns:u="urn:schemas-upnp-org:service:RenderingControl:1">
      <InstanceID>0</InstanceID>
      <Channel>Master</Channel>
    </u:GetVolume>
  </s:Body>
</s:Envelope>'
```

```xml
<CurrentVolume>22</CurrentVolume>
```

So port 8080 refuses to tell me the volume, and port 1418 just hands it over.

The same service also lists `SetVolume`, `SetMute`, `Play`, `Stop` and `SetAVTransportURI`, which tells the TV to load media from a URL. Anyone on the network can probably use those too, but I only confirmed reading.

### Netflix status, for everyone

The DIAL service was just as open:

```bash
curl -s http://192.168.1.109:57515/apps/Netflix
```

```xml
<name>Netflix</name>
<options allowStop="true"/>
<state>running</state>
```

It says Netflix is running and that it can be stopped remotely. I didn't try that either.

## Is that old web server vulnerable?

lighttpd 1.4.28 came out in 2010. A version number alone doesn't prove much, because vendors sometimes add fixes without changing it. So I looked for a harmless way to check.

[CVE-2014-2323 and CVE-2014-2324](https://download.lighttpd.net/lighttpd/security/lighttpd_sa_2014_01.txt) both come from a sloppy hostname check. Affected versions accept extra text after an IPv6 address in the `Host` header, and fixed versions should reject it. I sent one of those, plus a hostname that's always invalid as a control:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: [::1]abc' http://192.168.1.109:8060/
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: [zz]' http://192.168.1.109:8060/
```

```text
404
400
```

The server rejected the control but accepted the first one, so the fix is missing.

That still isn't an exploit. The bugs only matter if the server uses certain virtual-hosting modules, and I can't see that from outside.

## Trying to read files

The TV's discovery reply mentioned the Platinum UPnP library. It has two published path traversal bugs, [CVE-2019-16903](https://nvd.nist.gov/vuln/detail/CVE-2019-16903) and [CVE-2020-19858](https://osv.dev/vulnerability/CVE-2020-19858), so I asked for a harmless file:

```bash
curl -si --path-as-is 'http://192.168.1.109:1418/../../../../../../proc/version'
```

```text
HTTP/1.1 404 Not Found
```

I also tried URL-encoded versions, and repeated all of them on ports 2019 and 8060. None returned a file. That doesn't rule out every variation, but the easy ones don't work.

## So, can it be taken over?

Not by anything I've found so far. The well-known LG tools like [RootMyTV](https://github.com/RootMyTV/RootMyTV.github.io) target webOS, and this TV is older than that. These are the leads I think are worth following:

- **A startup script that runs as root.** The [ncplus](https://github.com/ddagunts/ncplus) project, which boots Debian on NetCast TVs, uses a file called `extra_conf` that LG's system runs at every boot. That's useful for keeping root, but you need a way to write the file first.
- **The firmware updater.** A researcher [reported a root shell](https://sploitus.com/exploit?id=B802E3C4-3F1F-5CE1-9A5C-64387C8D6634) on an LG NetCast Blu-ray system through a bug in how it parses update responses. Nobody has claimed it works on TVs.
- **The built-in browser.** It's probably full of old bugs, but I haven't identified its version yet.
- **The kernel.** Linux 3.0.13 is old enough for flaws like Dirty COW, but only once you're already running code on the TV.

## What I'd tell anyone with an old smart TV

The newest firmware I found on [LG's support page](https://www.lg.com/levant_en/support/product/lg-42LA7400.AMH) is dated December 2016, and my TV already has it. I'm not expecting more updates, so the fix is to limit who can reach it:

1. Put the TV on a guest or IoT network. Casting from your main network may stop working.
2. Make sure your router doesn't forward any ports to it, and turn off the router's UPnP if you don't need it.
3. If you only use it for streaming, take it offline and plug in a streaming stick that still gets updates.

## Next: the firmware

I've done most of what I can from outside without risking the TV. Next I want to unpack the firmware with [epk2extract](https://github.com/openlgtv/epk2extract) and look for:

- the lighttpd configuration, to see whether those 2014 bugs matter here
- whatever writes to `extra_conf`
- how the updater talks to LG, and whether it uses plain HTTP
- the program behind port 9955

If I find something good, that'll be part two.
