# [CVE-TBD] D-Link DCS-6501LH V3.03.02 Missing Authentication for Critical Function

## VulDB Submission Fields

- Vendor: D-Link
- Product: DCS-6501LH
- Version or Commit: V3.03.02
- Vulnerability: Missing Authentication for Critical Function (CWE-306)
- Advisory / Exploit URL: replace this with the URL of this directory after copying it to your public repository
- Description:

```
A missing authentication for critical function vulnerability was discovered in D-Link DCS-6501LH firmware v3.03.02. The main application aoni_ipc contains a production-line test server (initAppSockets and aoni_product_cmd_handle) that listens on TCP port 8090 on all interfaces and accepts a binary protocol that is protected only by a frame checksum. The listener is created only when the camera is in production mode at the moment aoni_ipc starts: product_mode_start reads the mode from the configuration key [Production] Enable in /mnt/conf/SystemConfig.ini or from the file /mnt/sd_card/productmode/productmode.sh, both of which are written by manufacturing tooling and cannot be created by any request. A correctly formed request that is sent while the camera is not in that mode is refused, and switching the mode after aoni_ipc has started has no effect until the application is started again. Once the camera has been started in production mode, any device on the local network can, without credentials, read the password that protects the RTSP stream (commands 19 and 139), the WiFi AP password (command 144), the MAC addresses, the serial number and firmware details, overwrite the serial number (command 14), request a reboot (command 132) or run the factory-reset routine followed by a reboot (command 133); further commands write the MAC address, mydlink keys and regional settings. Reproduction: with the camera started in production mode, run `python3 poc.py <camera-ip>`; the script sends command 19 to port 8090 and prints the reply, which contains `rtsp://admin:<device password>@<ip>/live/profile.0` without any login. The attack requires the production-mode state to be present before the last start of aoni_ipc and network access to the camera's LAN. Proposed CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:H (7.1).
```

---

## Technical Disclosure

### Summary

`aoni_ipc`, the main application of the D-Link DCS-6501LH, contains the server used on the
production line to test the camera. It listens on `0.0.0.0:8090` and speaks a short binary
protocol; the only validation of a request is a magic value and an 8-bit checksum. No
credential, token or source address is ever checked.

The service is not started on a normally configured camera. It is bound exactly once, when
`aoni_ipc` starts while the camera is in *production mode*. That mode is a device state: a
configuration key, or a file on the SD card. The request itself has no influence on it.

When the state is present, an unauthenticated LAN client can read the device password, the
WiFi AP password and device identifiers, change configuration and reboot or reset the camera.

### Affected Product and Firmware

- Vendor: D-Link
- Product: DCS-6501LH (hardware revision C1), mydlink pan & tilt network camera
- Firmware: **V3.03.02**, the newest version published by D-Link for this model
  (https://support.dlink.com/resource/products/DCS-6501LH/REVC1/FIRMWARE/ lists 3.01.02 and 3.03.02)
- Upgrade package `DCS6501LH_REVC_FIRMWARE_303B02.zip`, sha256
  `d30c1451f6593b6c02f8b794303311b988c948975ea075ab00ca26f79c21bf58`
- App partition inside the package (`mtd.bin`), sha256
  `73ee66c4bc5323fc9c2242ea7500b718436fc828dbd03848683bc27573844312`
- `/mnt/mtd/aoni_ipc` in that partition, sha256
  `8f010ddcdf27853e3048971e770611d5261b8caa5f53ce8e6b96393b54a2c559`
  (`AONI_IPC Make On Aug  4 2025 18:08:26 V3.03.02`, Ingenic T31, MIPS32r2 little-endian)
- Other firmware versions and other cameras built on the same application were not tested.

### Vulnerability Details and Root Cause

**The listener.** `initAppSockets` (0x00481CE4) creates the service:

```c
v0 = socket(2, 2, 6);                          /* AF_INET, SOCK_STREAM          */
*(DWORD *)&addr.sa_data[2] = inet_addr("0.0.0.0");
*(WORD *)addr.sa_data = -26081;                /* 0x9A1F -> port 8090           */
bind(dword_741260, &addr, 0x10);
listen(dword_741260, 10);
```

**The gate.** The only condition is the device mode, evaluated once when the process starts:

```c
int System_Platform_init(void)                 /* 0x00472A80 */
{
    ...
    product_mode_start();                      /* 0x00472500 */
    Rtsp_server_start();
    pf_mydlink_init();
}

int product_mode_start(void)
{
    if ( pf_cfg_is_product_mode() == 1 )       /* 0x0047C7C0 */
    {
        Common_config_led_status(6, 2, 2);
        aoni_product_main();                   /* 0x0048E980 -> initAppSockets */
    }
    return 0;
}

bool pf_cfg_is_product_mode(void)
{
    if ( dword_754CBC != 1 )
        return is_file_exist("/mnt/sd_card/productmode/productmode.sh") == 0;
    return 1;
}
```

`dword_754CBC` is loaded from `[Production] Enable` by `Config_Read_ProductionMode_info`
(0x0044F784). Nothing in `aoni_ipc` writes that key with the value 1; the only other writer of
the RAM flag is `common_reset_func_cb`, which is limited to another SoC profile. The SD-card
file is created by factory tooling.

**The request path.** `receiveAppMessage` (0x0048E71C) accepts every connection and keeps up to
four clients. `request_msg_parse` (0x0048DE24) only looks for the frame header and checks the
checksum. `aoni_product_cmd_handle` (0x0048C824) then switches on the command byte.

```
request : 55 AA | type | cmd | len_hi len_lo | payload[len] | checksum
response: 55 AA | 00   | cmd | len_hi len_lo | data[len]    | checksum
checksum = low byte of the sum of all preceding bytes
```

**What a client can do without logging in** (commands read in the decompiled code):

| cmd | effect |
|---|---|
| 19 | returns `{"rtspUrl": "rtsp://admin:<device password>@<ip>/live/profile.0", "ret": true}` |
| 139 | `{"opt": 0}` returns the mydlink PIN (the same device password); `{"opt": 1, ...}` sets it |
| 144 | `{"opt": 0}` returns the WiFi AP password; `opt 1` sets it |
| 6, 15, 24 | MAC addresses, serial number, vendor / model / version / firmware checksum |
| 14 | writes the serial number to the persistent configuration |
| 5 | writes the MAC address and re-runs MAC provisioning |
| 132 | `sync(); socket_system("reboot")` |
| 133 | `product_Factory_Setting()` (configuration defaults, WiFi configuration removed) and then `reboot` |
| 134 | formats the SD card |
| 140, 141, 142, 143, 145, 97 | read / write the mydlink number, the mydlink client private and public key, the country code, the model and a device key |

The password returned by command 19 is the value of `[Mydlink] pin_code`, the secret the RTSP
Digest prompt asks for (`produst_get_url`, 0x00484118, reads it through
`RtspServer_get_loginInfo`).

### Vulnerable Component / Function / Call Chain

```
System_Platform_init (0x00472A80)
  -> product_mode_start (0x00472500)
     -> pf_cfg_is_product_mode (0x0047C7C0)                 [gate: device mode at start]
     -> aoni_product_main (0x0048E980)
        -> initAppSockets (0x00481CE4)                      [bind 0.0.0.0:8090]
        -> aoni_product_serve_thread -> receiveAppMessage (0x0048E71C)   [no authentication]
           -> aoni_product_handle_app_message (0x0048E1F0)
              -> aoni_product_process_msg (0x0048E148) -> request_msg_parse (0x0048DE24)
                 -> aoni_product_cmd_handle (0x0048C824)   [command dispatch]
                    -> produst_get_url (0x00484118), produce_mydlink_pincode_handle (0x0048AA00),
                       product_set_sn (0x004866B0), product_Factory_Setting (0x0048889C), ...
```

### State Dependency Analysis

| Item | Detail |
|---|---|
| State variable `s` | production mode |
| Representation | RAM flag `dword_754CBC == 1`, or the file `/mnt/sd_card/productmode/productmode.sh` exists |
| Storage | `/mnt/conf/SystemConfig.ini`, key `[Production] Enable` (config partition, survives firmware upgrades); SD card |
| Writer `W` | manufacturing tooling. No network request has a data flow into `s`. |
| Reader `R` | `pf_cfg_is_product_mode`, called by `product_mode_start` |
| Read timing | once, while `aoni_ipc` starts (`System_Platform_init`) |
| Effect timing | the socket stays open for the life of the process; deleting the file or changing the key afterwards changes nothing for the running process |
| Gate | `connect()` to TCP 8090 succeeds and the request is parsed |
| Sink | the command handlers listed above |

A second effect of the same state: `pf_mydlink_init` (0x0049799C) calls
`RtspServer_set_ip_filter(0)` in production mode, so the RTSP sessions are also reachable
from the LAN; the password for them is what command 19 hands out.

### Why Parameter Constraints Are Insufficient

The input constraints are only the frame format. Satisfying them is trivial and is not
sufficient:

- with the camera in its normal state, TCP 8090 is not listening; the request fails with
  `connection refused` (verified 3/3);
- creating the state after `aoni_ipc` has started does not open the port: the reader ran once,
  at start (verified 3/3);
- the request cannot establish the state itself: no parameter reaches `dword_754CBC`, the INI
  key or the SD-card file.

The request only reaches `aoni_product_cmd_handle` when the state existed **before** the
process was started and the process was started **afterwards**.

### Required Operation Sequence

1. **State**: the camera is put into production mode - `[Production] Enable = 1` in
   `/mnt/conf/SystemConfig.ini`, or an (empty) file `productmode/productmode.sh` in the root
   directory of the camera's SD card.
2. **Effect**: `aoni_ipc` is started - power-cycle or reboot of the camera.
3. **Target request**: a frame as described above sent to TCP 8090, for example command 19.

Steps 1 and 2 are not something a network client can do; they are the precondition. The PoC
script shows all three steps in order and sends only read-only commands in step 3.

### Counterfactual Validation

Six groups, three runs each, on an emulated camera (see "Proof of Concept"):

| Group | Sequence | Result (3/3) |
|---|---|---|
| A | no state -> start -> request | port 8090 not listening, `aoni_product_main` never executed, `Connection refused` |
| B | SD-card file before start -> start -> request | port 8090 listening, command 19 answered |
| C1 | start without state -> create file -> request | `Connection refused` |
| C2 | start with file -> delete file -> request | still answered |
| B2 | `[Production] Enable = 1`, no file -> start -> request | port 8090 listening, answered |
| D | state -> start -> **no request** | listener only, nothing else |

### Deduplication Record

| Source | Query | Result |
|---|---|---|
| NVD API 2.0 | `DCS-6501LH` | 2 records: CVE-2026-113735, CVE-2026-125079 |
| NVD API 2.0 | `aoni_ipc`, `D-Link DCS factory test`, `D-Link camera product test port`, `D-Link DCS-6100LH`, `D-Link DCS-8000LH factory` | 0 records |
| VulDB (web search) | `site:vuldb.com "D-LINK" "DCS-6501LH"` | entries for the two CVEs only |
| VulDB (web search) | `site:vuldb.com D-LINK camera "8090" OR "factory test" OR "production test" OR "product test"` | no results |
| VulDB (web search) | `site:vuldb.com "aoni_ipc" D-LINK` | entry for CVE-2026-113735 only |
| D-Link advisory SAP10370 | full list (DCS-8300LHv2, same RTSP/ONVIF code family) | six issues: two RTSP Digest buffer overflows, four ONVIF flaws; no production-test service |
| GitHub code search | `"aoni_product_cmd_handle"`, `"PRODUCT_FACRORY_SETING"`, `"PRODUCT_REBOOT_CMD"`, `DCS-6501LH 8090` | 0 results |
| Firmware fingerprint | official 3.03.02 upgrade package vs. tested image | partitions byte-identical |

### Authentication Requirements and Attack Conditions

- No authentication of any kind is required on TCP 8090: neither a credential nor a source
  address is checked.
- Preconditions: (1) the camera was in production mode when `aoni_ipc` last started;
  (2) the attacker can reach the camera's LAN.
- No user interaction is needed once the preconditions hold.

### Proof of Concept and Reproduction

`poc.py` in this directory. It is read-only: it sends commands 24, 19, 139, 144, 15 and 6 and
never a command that changes configuration, formats media or reboots.

```
python3 poc.py <camera-ip> [--port 8090] [--yes]
```

```
[step 0] control: request before the state exists
    command 24 -> connect failed: Connection refused
[step 1] state: create productmode/productmode.sh on the camera's SD card
           (or [Production] Enable = 1 in its configuration)
    press Enter when done ... 
[step 2] effect: power-cycle the camera and wait until it has started
    press Enter when done ... 
[step 3] target requests on TCP 8090, no credentials
    command 24  (device information): {"Vendor": "Aoni", "DevModel": "AONI_IPC", "version": "V3.03.02", "fw_checksum": "8f4a69164c3164ccc909fd1b137c1027", "ret": true, "Product_CFG_Version": "", "hwVersion": "C1"}
    command 19  (RTSP URL including the device password): {"rtspUrl": "rtsp://admin:L4bPin902@/live/profile.0", "ret": true}
    command 139 (mydlink PIN code): {"ret":true,"opt":0, "pin_code":"L4bPin902" }
    command 144 (WiFi AP password): {"ret":true,"opt":0, "ap_pwd":"123456789" }
    command 15  (serial number): {"sn": "LAB-SN-0001", "ret": true}
    command 6   (MAC addresses): {"wlan0": "0012aa000000", "eth0": "b6871fc5ad49", "ret": true}

RESULT: factory-test service answered 6 read commands without authentication
```

The same requests without the production-mode state end at step 0 with `Connection refused`.

How the state was reproduced for the test: on an emulated camera (see next section) the file
`/mnt/sd_card/productmode/productmode.sh` was created and the application was started; a
second run used `[Production] Enable = 1` in `SystemConfig.ini` instead.

### Observed Results and Evidence

The firmware was run in an emulated environment: the extracted root filesystem and app
partition in a chroot under `qemu-mipsel-static`, with private mount, PID and network
namespaces on a lab host (`<host>`), tree under `<rehost-dir>`. The camera has no ISP or video
encoder in that environment, so the tested copy of `aoni_ipc` differs from the shipped binary in
two groups of functions: `System_Hal_init` returns 0 and seven `av_stream_*` accessors return
failure instead of touching the absent encoder (24 instruction words in total, sha256 of the
test copy `5bd76e4d28bd2a240a016cd688f035e29c3cb3795b8ae9b80b90bcb297ce7cf3`). Nothing in
`aoni_product_*`, `initAppSockets`, `request_msg_parse` or the command handlers was modified;
all addresses in this document are those of the shipped binary.

Raw log of the experiment driver, round 1 of 3 (whitespace collapsed; the
`8090 cmd` lines are the replies of the camera):

```
== A r1 (normal mode) | flag=no prodEna=0 listen8090=0 rtsp_filter_log=0 | 11:36:21
   8090 cmd 19 : CONNECT-FAILED [Errno 111] Connection refused
== B r1 (product mode, SD-card flag) | flag=yes prodEna=0 listen8090=1 rtsp_filter_log=1 | 11:37:17
   8090 cmd 19 : cmd=19 len=66 checksum_ok=True body=b'{"rtspUrl": "rtsp://admin:L4bPin902@/live/profile.0", "ret": true}'
   8090 cmd 139 opt0: cmd=139 len=45 checksum_ok=True body=b'{"ret":true,"opt":0, "pin_code":"L4bPin902" }'
   8090 cmd 144 opt0: cmd=144 len=43 checksum_ok=True body=b'{"ret":true,"opt":0, "ap_pwd":"123456789" }'
   8090 cmd 140 opt0: cmd=140 len=42 checksum_ok=True body=b'{"ret":true,"opt":0, "mydlink_number":"" }'
   8090 cmd 24 : cmd=24 len=175 checksum_ok=True body=b'{"Vendor": "Aoni", "DevModel": "AONI_IPC", "version": "V3.03.02", "fw_checksum": "8f4a69164c3164ccc909fd1b137c1027", "ret": true, "Product_CFG_Version": "", "hwVersion": "C1"}'
== C r1 (product mode, INI Production/Enable=1) | flag=no prodEna=1 listen8090=1 rtsp_filter_log=1 | 11:38:14
   8090 cmd 19 : cmd=19 len=66 checksum_ok=True body=b'{"rtspUrl": "rtsp://admin:L4bPin902@/live/profile.0", "ret": true}'
```

Rounds 2 and 3 are identical. `rtsp_filter_log` counts the firmware line `RTSP server ip filter : 0`
in the boot log, i.e. the RTSP LAN restriction is off in production mode.

`L4bPin902` is the device password that had been configured on the emulated camera for the test
(not the factory default); it is returned in clear text. The host part of the RTSP URL is empty
because the emulated camera reports no IP address in this environment.

Counterfactual runs, round 1 of 3 (raw driver log, whitespace collapsed):

```
A  r1 | flag=no prodEna=0 listen8090=0 product_main_log=0 | CONNECT-FAILED [Errno 111] Connection refused
B  r1 | flag=yes prodEna=0 listen8090=1 product_main_log=2 | cmd=19 len=66 checksum_ok=True body=b'{"rtspUrl": "rtsp://admin:L4bPin902@/live/profile.0", "ret": true}'
C1 r1 | flag=yes prodEna=0 listen8090=0 product_main_log=0 | CONNECT-FAILED [Errno 111] Connection refused
C2 r1 | flag=no prodEna=0 listen8090=1 product_main_log=2 | cmd=19 len=66 checksum_ok=True body=b'{"rtspUrl": "rtsp://admin:L4bPin902@/live/profile.0", "ret": true}'
B2 r1 | flag=no prodEna=1 listen8090=1 product_main_log=2 | cmd=19 len=66 checksum_ok=True body=b'{"rtspUrl": "rtsp://admin:L4bPin902@/live/profile.0", "ret": true}'
D  r1 | flag=yes prodEna=0 listen8090=1 product_main_log=2 | request_sent=no responses=0
```

`product_main_log` is the number of `aoni_product_main` lines in the boot log of that run.

Integrity and availability, emulated camera only, with the `reboot` command replaced by a marker
so that nothing was really restarted (raw driver log, whitespace collapsed; the serial number
had been removed from both files that hold it before the run):

```
read before : cmd=15 len=23 checksum_ok=True body=b'{"sn": "", "ret": true}'
write : cmd=14 len=13 checksum_ok=True body=b'{"ret": true}'
read after : cmd=15 len=34 checksum_ok=True body=b'{"sn": "LAB-SN-0001", "ret": true}'
INI line : SN = LAB-SN-0001
cmd 132 : cmd=132 len=13 checksum_ok=True body=b'{"ret": true}'
reboot marker: reboot requested by pid 88 at 06:36:48
cmd 133 : cmd=133 len=13 checksum_ok=True body=b'{"ret": true}'
reboot marker: reboot requested by pid 102 at 06:37:02
log lines : 2026-11-25 06:37:00 info [aoni_product_cmd_handle:6563]========PRODUCT_FACRORY_SETING==========|
```

After the write the new serial number is present in `/mnt/conf/SystemConfig.ini` and in the
identity backup `/mnt/conf/DevImportId.ini`, i.e. two persistent files were changed by the
unauthenticated command.

Not executed: command 134 (format SD card), command 5 (write MAC) and the write variants of
commands 139-145; they are documented from the code.

### Security Impact

For a camera that was started in production mode, an unauthenticated attacker on the LAN can:

- obtain the device password and the WiFi AP password, and with the first one watch the RTSP
  stream, whose LAN restriction is also disabled in this mode;
- read device identifiers (MAC addresses, serial number, model, firmware checksum);
- change the serial number, MAC address, PIN, mydlink keys and regional settings;
- reboot the camera or reset it to factory defaults.

The production-mode state is not the normal operating state of the camera; it is entered
through manufacturing tooling or an SD card prepared with the flag file. No way was found to
enter it from the network.

### CWE and CVSS Vector

- CWE-306: Missing Authentication for Critical Function
- CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:H - 7.1 (High)

`AC:H` stands for the production-mode precondition; `C:H` for the device and AP passwords;
`I:L` for the configuration write that was executed (serial number); `A:H` for the reboot and
factory-reset commands.

### Related CVEs / Novelty Analysis

Two vulnerabilities are published for this firmware version, both about credential values and
neither about the production-test service:

- CVE-2026-113735 - predictable root password derived from the MAC address
  (`mydlink_set_root_pwd`);
- CVE-2026-125079 - hard-coded default PIN (`mydlink_default_sys_info`).

On a camera that still uses the default PIN, command 19 returns that default, which is
CVE-2026-125079; on a camera with a configured PIN, as tested here, it returns the configured
value. The root cause here is the absence of authentication on a separate service; the fix is
independent.

D-Link advisory SAP10370 (six RTSP/ONVIF issues of the DCS-8300LHv2) does not list a
production-test service either.

### Suggested Remediation

- Do not build the production-test server into retail firmware, or keep the listener unbound
  unless an explicit, authenticated manufacturing step enables it.
- If the service must stay, require a per-device secret for every command, bind it to a
  dedicated manufacturing interface only, and never return credentials or key material.
- Clear `[Production] Enable` and the SD-card flag as part of the final manufacturing step.

### Disclosure Status

- Reported to the vendor: yes.
- CVE assigned: no (CVE-TBD).
- Public disclosure: this directory only; no public advisory yet.
