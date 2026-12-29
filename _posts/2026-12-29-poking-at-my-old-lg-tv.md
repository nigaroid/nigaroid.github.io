---
title: "Scanning My 2013 LG Smart TV For Fun"
date: 2026-12-29 17:16:00 +0400
categories: [Security Research, IoT]
tags: [iot, smart-tv, lg, netcast, nmap, upnp, enumeration]
description: I scanned my own LG TV, found seven open ports, and checked what each one does.
toc: true
comments: true
---

I have an old LG TV on my home network. I scanned it to see which ports are open, what runs on them, and if someone could take over the TV.

TL;DR I did not get root. I found a media service with no login and a web server from 2010.

> This is my own TV on my own network. Only test devices you own or have permission to test.
{: .prompt-warning }

## The First Scan

I started with a full TCP and UDP scan:

```bash
nmap 192.168.1.109 -sS -sU -v -p-
```

It found three open TCP ports early in the scan:

```text
Discovered open port 8080/tcp on 192.168.1.109
Discovered open port 59719/tcp on 192.168.1.109
Discovered open port 8060/tcp on 192.168.1.109
```

A full UDP scan can take hours, because many devices limit how fast they reply. For UDP, `--top-ports 100` is a better start.

## Finding The TV Model

Roku devices use port 8060, so I first thought this was a Roku. I checked with a Roku request:

```bash
curl -si http://192.168.1.109:8060/query/device-info
```

```text
HTTP/1.1 404 Not Found
Server: lighttpd/1.4.28
```

It was not a Roku. It was an old lighttpd web server. Next I checked port 8080:

```bash
curl -si http://192.168.1.109:8080/
```

```text
HTTP/1.1 404 Not Found
SERVER: Linux/3.0.13 UDAP/1.0 42LA7400-TC/04.28.18
```

This header shows the Linux version, the TV model and the firmware version. The TV is an **LG 42LA7400-TC** from 2013. It runs NetCast 4.0, which LG used before webOS.

## Finding More Ports

Smart TVs use SSDP so that phones and laptops can find them. I sent this SSDP request to UDP port 1900:

```text
M-SEARCH * HTTP/1.1
HOST: 239.255.255.250:1900
MAN: "ssdp:discover"
MX: 2
ST: ssdp:all
```

The TV replied with a new port, 1418:

```text
HTTP/1.1 200 OK
Location: http://192.168.1.109:1418/
Server: Linux/i686 UPnP/1.0 DLNADOC/1.50 Platinum/1.0.3.0
```

Port 59719 has a file called `/dd.xml`. It is part of DIAL, a protocol that phones use to open apps on a TV. The response had a header with another port, 57515:

```text
Application-URL: http://192.168.1.109:57515/apps/
```

A full TCP scan found two more ports, 2019 and 9955. This is the full list:

| Port | Service |
|---|---|
| 1418 | UPnP/DLNA media player |
| 2019 | Probably another DLNA media service (`Neptune/1.1.3`) |
| 8060 | lighttpd 1.4.28 |
| 8080 | LG remote control API (UDAP/ROAP) |
| 9955 | Unknown, does not answer HTTP |
| 57515 | DIAL app control |
| 59719 | DIAL device description |

The high ports may change after a reboot.

## What Works Without A Login

All the tests in this post only read information from the TV.

### Remote Control API

The API on port 8080 can press keys and change channels. I asked it for the volume:

```bash
curl -si -A 'UDAP/2.0' 'http://192.168.1.109:8080/udap/api/data?target=volume_info'
```

```text
HTTP/1.1 401 Unauthorized
```

I got the same error for the current channel and the channel list. This API needs pairing first.

### Media Player

The UPnP service on port 1418 does not need pairing. I read the device ID first, then asked for the volume:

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

Port 8080 blocked this information, but port 1418 returned it.

This service also lists `SetVolume`, `SetMute`, `Play`, `Stop` and `SetAVTransportURI`. The last one loads media from a URL. Other people on the network can probably use these too, but I did not test them.

### Netflix Status

The DIAL service also has no login:

```bash
curl -s http://192.168.1.109:57515/apps/Netflix
```

```xml
<name>Netflix</name>
<options allowStop="true"/>
<state>running</state>
```

It shows that Netflix is running and that it can be stopped over the network. I did not test stopping it.

## Checking The Old Web Server

lighttpd 1.4.28 is from 2010. The version number is not enough to say it is vulnerable, because vendors sometimes add fixes without changing the version.

[CVE-2014-2323 and CVE-2014-2324](https://download.lighttpd.net/lighttpd/security/lighttpd_sa_2014_01.txt) are caused by a weak check of the `Host` header. Vulnerable versions accept extra text after an IPv6 address. Fixed versions should reject it.

I sent two requests. The first has extra text after an IPv6 address. The second is always invalid, so I used it to compare:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: [::1]abc' http://192.168.1.109:8060/
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: [zz]' http://192.168.1.109:8060/
```

```text
404
400
```

The server accepted the first one and rejected the second one. This means the fix is missing.

I did not get a working exploit from this. The bugs only matter if the server uses certain virtual hosting modules, and I do not know if it does.

## Trying To Read Files

The SSDP reply showed that the TV uses the Platinum UPnP library. This library has two known path traversal bugs, [CVE-2019-16903](https://nvd.nist.gov/vuln/detail/CVE-2019-16903) and [CVE-2020-19858](https://osv.dev/vulnerability/CVE-2020-19858). I tried to read `/proc/version`, which only contains the kernel version:

```bash
curl -si --path-as-is 'http://192.168.1.109:1418/../../../../../../proc/version'
```

```text
HTTP/1.1 404 Not Found
```

I also tried URL-encoded paths, and tested ports 2019 and 8060 the same way. None of them returned the file. Other paths may still work.

## Can Someone Take Over The TV?

I did not find a way to do it. Tools like [RootMyTV](https://github.com/RootMyTV/RootMyTV.github.io) are for webOS, and this TV runs NetCast. These are the things I want to check next:

- **Startup script:** The [ncplus](https://github.com/ddagunts/ncplus) project runs Debian on NetCast TVs. It uses a file called `extra_conf`, which the TV runs as root at every boot. I would need a way to write to this file first.
- **Firmware updater:** A researcher [reported a root shell](https://sploitus.com/exploit?id=B802E3C4-3F1F-5CE1-9A5C-64387C8D6634) on an LG NetCast Blu-ray system, using a bug in the updater. I do not know if my TV has the same bug.
- **Browser:** The built-in browser is probably old and may have known bugs. I have not found its version yet.
- **Kernel:** Linux 3.0.13 is old and may be affected by bugs like Dirty COW. To use one, I would already need to run code on the TV.

## How To Protect An Old Smart TV

The newest firmware I found on [LG's support page](https://www.lg.com/levant_en/support/product/lg-42LA7400.AMH) is from December 2016. My TV already has it, and I do not expect more updates. These steps can help:

1. Put the TV on a guest or IoT network. Casting from your main network may stop working.
2. Check that your router does not forward any ports to the TV. Turn off UPnP on the router if you do not need it.
3. If you only use the TV for streaming, disconnect it from the network and use a streaming stick that still gets updates.

## Next Steps

Next I will unpack the firmware with [epk2extract](https://github.com/openlgtv/epk2extract) and check:

- the lighttpd config, to see which modules it uses
- what writes to `extra_conf`
- if the updater uses plain HTTP
- which program uses port 9955

I will write a second post if I find something.
