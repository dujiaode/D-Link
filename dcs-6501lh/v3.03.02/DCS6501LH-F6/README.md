# DCS6501LH-F6: Missing authentication in the production-test service

**Reported device:** D-Link DCS-6501LH, hardware revision C1, firmware V3.03.02.

## When the issue applies

The source report found that the camera starts a manufacturing test service without authenticating clients when it boots in production mode. The service was not active in the normal operating configuration tested. The report did not identify a way to enable production mode remotely.

## Impact

On an affected camera already in production mode, a client on the local network could read device or Wi-Fi credentials, change device settings, or interrupt service by restarting or resetting the camera.

## Recommended remediation

Remove the test service from retail firmware and clear production-mode settings before shipment. If manufacturing still requires the service, restrict it to a dedicated interface, authenticate each command with a per-device credential, and never return stored credentials. If a deployed unit was exposed, rotate its device and Wi-Fi credentials.

Source: `Zimo-666/Firm_Vuln`, report F6, revision `78052248ae41`. These findings describe the reported configuration; they do not establish whether other revisions are affected.
