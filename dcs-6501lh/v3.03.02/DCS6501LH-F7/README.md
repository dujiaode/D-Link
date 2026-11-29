# DCS6501LH-F7: Authentication bypass in the live video stream

**Reported device:** D-Link DCS-6501LH, hardware revision C1, firmware V3.03.02.

## When the issue applies

The source report found that the camera's RTSP streaming service could treat a client as trusted without verifying its credentials. The finding applies when the camera starts with local-network access to the stream enabled. The default configuration tested blocked that access; the report did not establish which normal user action, if any, enables it.

## Impact

In the affected configuration, a client on the same local network could view live camera video without the device password, compromising the privacy of people in view. The report does not establish exposure from the internet.

## Recommended remediation

Require authentication for all network clients, regardless of how they identify themselves. If an internal relay needs an exception, limit it to a local-only channel that network clients cannot reach. Until a fix is verified, keep LAN streaming disabled where possible and isolate the camera from untrusted clients.

Source: `Zimo-666/Firm_Vuln`, report F7, revision `78052248ae41`. These findings describe the reported configuration; they do not establish whether other revisions are affected.
