# [CVE-TBD] D-Link DIR-600L REVB 2.17b02 Cross-site Scripting (CWE-79), Missing Authentication for Critical Function (CWE-306)

## VulDB Submission Fields

- Vendor: D-Link
- Product: DIR-600L REVB
- Version or Commit: 2.17b02
- Vulnerability: Cross-site Scripting (CWE-79), Missing Authentication for Critical Function (CWE-306)
- Advisory / Exploit URL: replace this with the URL of this directory after copying it to your public repository
- Description:

```
A stored cross-site scripting vulnerability was discovered in D-Link DIR-600L firmware v2.17b02 (hardware revision B, the last firmware for this revision; end-of-life). The LAN DHCP server /usr/sbin/udhcpd parses DHCP option 12 (hostname) from LAN clients and records the lease with a 64-byte hostname field; the lease is published into the configuration database by /etc/events/UPDATELEASES.sh through updateleases, which stores the client string in /runtime/inf:<n>/dhcps4/leases/entry:<n>/hostname after stripping only leading spaces and dashes. That value is later echoed into HTML without escaping by /htdocs/webinc/body/draw_elements.php and /htdocs/webinc/body/adv_mac_filter_list.php ("<option value=\"".query(\"ipaddr\")."\">".query(\"hostname\")." (".query(\"ipaddr\").")</option>"), inside pages assembled by /htdocs/webinc/templates.php, which performs no server-side session check (the session level is only embedded as the JavaScript value AUTHORIZED_GROUP). Reproduction: an unauthenticated LAN client sends a DHCP request whose option 12 is <b>PWNMARK</b>; once the lease is published, a request to http://<router>/bsc_lan.php or http://<router>/adv_mac_filter.php returns HTTP 200 with the markup emitted live inside the option element, without any cookie. Any administrator who later opens those pages executes the attacker's markup in the router's web origin. Impact: script execution with the administrator's session in the router web interface, allowing configuration changes, firmware upload and data exfiltration; the attacker needs no credentials and only Layer-2 adjacency to the LAN DHCP service. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N (4.8).
```

---

## Technical Disclosure

### Summary

The DIR-600L rev B LAN DHCP server stores the hostname that a DHCP client supplies in option 12,
publishes it into the runtime configuration database, and the web interface prints it into HTML
without escaping. Because the device's page scripts are served without a server-side session
check, the value is reachable unauthenticated; the payload is stored in the device and fires in the
browser of an administrator who opens the LAN setup or MAC filter page.

### Affected Product and Firmware

- Vendor: D-Link
- Product: DIR-600L, hardware revision B
- Firmware: 2.17 (build 2.17b02, 2014-03-13), the highest release in D-Link's legacy archive for
  rev B (`DIR-600L_REVB_FIRMWARE_2.17.ZIP`, SHA-256
  `ff3f03b8e376841f584aabb17426f61b0e49072bf80a0172f20fb10bd13d274f`); image SHA-256
  `49b216695c0b4e7f62085a37baa58490e6dbd08c5ab4e9216b804427d8c595a1`. End-of-life.

### Vulnerability Details and Root Cause

1. **Input (another program).** `/usr/sbin/udhcpd` is the LAN DHCP server
   (`/var/servd/LAN-1-udhcpd.conf`, interface `br0`, pool `192.168.0.100-199`). Its DHCP option
   table contains `hostname` (option 12), and `write_leases` records each lease as
   0x10 + 4 + 4 + 4 + **0x40** bytes, i.e. with a 64-byte per-lease hostname field.
2. **Publication.** `/etc/events/UPDATELEASES.sh` runs
   `phpsh /etc/events/UPDATELEASES.php INF=$1 FILE=$2`, which calls
   `updateleases -a -f <lease file> -p /runtime/inf:<n>/dhcps4/leases`. `updateleases` writes the
   lease fields with `xmldbc_set`, including
   `.../entry:%d/hostname`; the value is copied verbatim apart from leading spaces and dashes
   being skipped.
3. **Sink.** `htdocs/webinc/body/draw_elements.php`
   (`DRAW_select_dhcpclist`) and `htdocs/webinc/body/adv_mac_filter_list.php` print it raw:

```php
echo '<option value="'.query("ipaddr").'">'.query("hostname").' ('.query("ipaddr").')</option>';
```

   Included by `web/bsc_lan.php` (LAN setup) and the MAC filter pages.
4. **No authentication on the page shell.** `htdocs/webinc/templates.php` embeds
   `AUTHORIZED_GROUP` as a JavaScript value only; configuration data is fetched afterwards through
   the authenticated `getcfg.php`, but what the page scripts print during generation is delivered
   to anyone.

### Vulnerable Component / Function / Call Chain

```
LAN client ── DHCP REQUEST (option 12 = <b>PWNMARK</b>) ──► udhcpd (root, br0)
   └─ /var/servd/LAN-1-udhcpd.lease                      [lease record, 0x40-byte hostname field]
        └─ event UPDATELEASES ─► /etc/events/UPDATELEASES.sh ─► updateleases
             └─ xmldbc_set /runtime/inf:1/dhcps4/leases/entry:N/hostname  <b>PWNMARK</b>
                  └─ GET /bsc_lan.php  (no cookie)
                       └─ templates.php ─► draw_elements.php / adv_mac_filter_list.php
                            └─ echo '<option …>'.query("hostname")   ← live markup, unescaped
```

### Proof of Concept and Reproduction

`poc.sh <router-lan-ip>` demonstrates the sink with the lease node that `updateleases` produces
(the DHCP exchange itself needs Layer-2 adjacency to the device's own DHCP server:

1. Publish the lease entry the way `updateleases` does (on a test device, from the device shell):
   `xmldbc -s /runtime/inf:1/dhcps4/leases/entry:1/hostname "<b>PWNMARK</b>"`
2. Request the page without a cookie:
   `curl -s http://<router>/bsc_lan.php | grep -n XSSMARK`

Observed on the emulated device:

```
GET /bsc_lan.php         -> HTTP 200, 57330 bytes, "XSSMARK" occurs 24 times
 1335:	<option value=""><b>XSSMARK</b> ()</option>      <- markup intact, not escaped
GET /adv_mac_filter.php  -> HTTP 200, 43383 bytes, 24 occurrences
  720:	<option value=""><b>XSSMARK</b></option>
```

Control: the same requests with a plain hostname such as `labhost` print it as text
(`<option value="">labhost ()</option>`), i.e. the element is not escaped at all.

### Impact

An attacker on the LAN (no credentials) stores markup in the device; an administrator who opens
the LAN setup or MAC filter page runs it in the router's web origin. In that origin the attacker
can drive the authenticated configuration interfaces (change settings, upload firmware, reboot)
and read page data, subject to the administrator visiting the page.

### CWE and CVSS Vector

CWE-79 (Improper Neutralization of Input During Web Page Generation), CWE-306 (Missing
Authentication for Critical Function). `CVSS:3.1/AV:A/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` — **4.8
(Medium)**: adjacent network, no privileges, victim must open a page, scope changed (script runs
in the router's origin), limited confidentiality/integrity impact.

### Related CVEs / Novelty Analysis

- D-Link DHCP hostname issues on other models are DHCP-**server** command injection in `udhcpcd`
  (CVE-2025-14659, CVE-2025-69542, CVE-2026-7067) — different sink, different models.
- NVD keyword searches found no DIR-600L record for a DHCP-hostname XSS.
- Team repository: no entry.

### Suggested Remediation

HTML-escape every value printed into a page (the page generation path currently escapes nothing),
and put the session check in a common server-side include so page bodies are not generated for
unauthenticated clients at all. Restrict the length and character set of a stored lease hostname.

### Disclosure Status

Reported to the vendor: yes.
