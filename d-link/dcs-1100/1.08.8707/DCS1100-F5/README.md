# [CVE-TBD] D-Link DCS-1100 1.08.8707 Improper Certificate Validation (CWE-295)

## VulDB Submission Fields

- Vendor: D-Link
- Product: DCS-1100
- Version or Commit: v1.08.8707
- Vulnerability: Improper Certificate Validation (CWE-295)
- Advisory / Exploit URL: replace this with the URL of this directory after copying it to your public repository
- Description:

```
An improper certificate validation vulnerability was discovered in D-Link DCS-1100L (DCS-1100 Rev.A) firmware v1.08.8707. The mydlink cloud agent /opt/signalc, which runs as root, connects to signal.mydlink.com:443 with OpenSSL and never enables peer verification: xmessage_Application_DefaultAPP_TimerCB calls SSLv23_method, SSL_CTX_new, SSL_new, SSL_set_fd and SSL_connect without loading a CA or setting a verify callback, so every certificate is accepted. The login protocol only authenticates the camera: an ACK with status 200 makes the agent log "Auth Success", and every later server packet whose To attribute equals the camera's MAC address is dispatched by application ID without a signature or MAC (xmessage_ProcessMessage). An attacker who can intercept or redirect the connection (ARP or DNS spoofing on the camera's LAN, a rogue router) can therefore act as the cloud and send an ExecuteTask request (application 67028270-5107-0358-2462-666989318360); ExecuteTaskAPP_RecvCB passes its command attribute to popen() as root and returns the output in the ACK. Reproduction: run `python3 poc.py` on a machine that the camera reaches as signal.mydlink.com; the script completes the TLS handshake with a self-signed certificate, answers the login exchange, sends `id` and prints `uid=0(root) gid=0(root)` as returned by the camera. The camera has to be set up with a mydlink account (the normal state of a camera that uses the mydlink service); a camera without an account accepts the login but runs no commands. The same unauthenticated channel also carries a firmware upgrade application that downloads an image over plain HTTP from a URL supplied by the server (not executed in the proof of concept). Proposed CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H (5.9).
```

---

## Technical Disclosure

### Summary

`/opt/signalc` is the mydlink cloud agent of the camera. It opens a TLS connection to `signal.mydlink.com:443` and accepts any server certificate. Inside that connection it speaks the proprietary xmessage protocol, which proves the camera to the server but never the server to the camera: server packets are trusted as soon as their destination is the camera's MAC address. One of the applications that the server can address, ExecuteTask, runs an arbitrary shell command as root and returns the output. A machine that can intercept or redirect the connection to the cloud therefore gets a root shell on the camera without any credential.

### Affected Product and Firmware

- Vendor: D-Link
- Product: DCS-1100
- Version: v1.08.8707 (image `DCS-1100L_DCS-1130L_1.08_8707.bin`, SHA-256 `b472a423b7aa20855fa0b5ebd2508e337fb933c67e43630f3aba196bf5fe1c57`), the last firmware published on the vendor's support page for this model. The agent `/opt/signalc` (162384 bytes, SHA-256 `0d6ee5db102e2e37e649c9bd0a0f49af1f02aa49434fe53ff77906a867b0ffe4`, build string 2015/04/01) links OpenSSL 0.9.8l.
- The same image is used by DCS-1100L and DCS-1130L; both are affected. The product is end-of-life.

### Vulnerability Details and Root Cause

Three properties of `/opt/signalc` (non-PIE ARM binary, runs as root; started by `/opt/opt.local start` from the boot sequence and restarted every 5 seconds by `/opt/mydlink-watch-dog.sh`) combine:

1. **No server certificate verification.** `xmessage_Application_DefaultAPP_TimerCB` (0x15628) creates the connection to the cloud with `SSLv23_method`, `SSL_CTX_new`, `SSL_new`, `SSL_set_fd`, `SSL_CTX_set_timeout` and `SSL_connect`. The binary imports no `SSL_CTX_set_verify`, `SSL_CTX_load_verify_locations`, `SSL_get_verify_result` or X.509 function at all, so the OpenSSL default applies: a client context with verification switched off. `SSL_connect()` succeeds with any certificate, for any name.

```c
/* xmessage_Application_DefaultAPP_TimerCB, 0x15628 (decompiled) */
SSL_load_error_strings();
SSL_library_init();
ctx = SSL_CTX_new(SSLv23_method());
ssl = SSL_new(ctx);
SSL_set_fd(ssl, fd);
SSL_CTX_set_timeout(ctx, ...);
ret = SSL_connect(ssl);          /* no CA store, no verify callback */
```

2. **One-way login.** After `SSL_connect()` the agent sends a login packet. The server answers with an ACK carrying status 401 and a 4-byte challenge in the token field; the agent replies with a hash derived from the challenge and a key compiled into the binary, which proves the camera to the server. Nothing in the exchange proves the server to the camera: `xmessage_Application_DefaultAPP_CB` (0x154A8) logs `Auth Success` for every ACK of type 1 whose status is 200, switches the state to 10 and hands the ACK to the system callback, which stores the account fields (ID8, portal URL, access key, external IP) found in the ACK.

3. **No authentication of server commands.** `xmessage_ProcessMessage` (0x160BC) accepts every packet that is not an ACK when its `To` attribute equals the camera's own MAC address, looks the application up by its ID and calls its receive callback. No signature, MAC or sequence window protects the packet; the MAC address is public: the camera sends it in clear in its first packet and returns it to unauthenticated discovery requests.

```c
/* xmessage_ProcessMessage, 0x160BC (decompiled, abridged) */
if (msg->type == 1) { /* ACK: find the sent message by SEQ and call its callback */ }
else {
    if (strcmp(To, MyMAC)) return -12;          /* "Not My Message , ingore it" */
    app = find_app(AppID);                       /* the only check on server packets */
    ...
    app->recv_cb(msg, ...);                      /* "Find APP [%s] , pass message to handler" */
}
```

The ExecuteTask application (ID `67028270-5107-0358-2462-666989318360`) is registered for every camera that is set up with an account. Its callback `ExecuteTaskAPP_RecvCB` (0xCB0C) reads attribute 5 as a string and runs it:

```c
/* ExecuteTaskAPP_RecvCB, 0xCB0C (decompiled, abridged) */
xmessage_Message_Attribute_Get_String(msg, 5, cmd);
output = xmessage_Util_ExecuteWaitFullResult(cmd);   /* 0x18A3C: popen(cmd, "r") */
/* ACK with the same SEQ, status 200, attribute 12 = output */
```

`xmessage_Util_ExecuteWaitFullResult` (0x18A3C) calls `popen(command, "r")` and reads the output in 2688-byte blocks until the command ends. The same callback also accepts `CMD=RECONNECT`, `CMD=LOGLEVEL=<n>` and `uplog <token> <url>` (uploads the camera's log archive to a URL).

**Precondition.** The applications are registered by `System_InitialApp` (0xA4F0) only when the camera is registered with an account (`DLink15 Register_byte` = 1 in TinyDB, the entry the setup helper `/opt/dldps2121` writes). On a camera without an account the agent switches to its factory-default mode after the login and registers only the information application; a command request then ends in the default handler ("Can't find message ... use default handler"). This was verified as control B below.

**Wire format (xmessage).** Header of 24 bytes: magic `BA BE FE FA`; token (4 bytes, challenge or its hash during the login); version (1, value 16); type (1: 0 request, 1 ACK, 2 response); TID (2, little-endian); SEQ (2, little-endian); status (2, big-endian, e.g. 200 or 401); time stamp (4, big-endian); attribute length (4, big-endian). Attributes follow as flags (1), tag (1), length (2, big-endian) and value; strings are NUL-terminated. Tags used here: 1 From, 2 To, 3 application ID, 5 command, 12 output. The cloud address used in the `From`/`To` attributes is the fixed string `407edfb0-cbd5-4b5b-be63-2b3b632b0cc1`.

### Vulnerable Component / Function / Call Chain

- Binary: `/opt/signalc` (root)
- `xmessage_Application_DefaultAPP_TimerCB` (0x15628): `SSLv23_method` -> `SSL_CTX_new` -> `SSL_new` -> `SSL_set_fd` -> `SSL_connect`, no verification
- `xmessage_Application_DefaultAPP_CB` (0x154A8): every ACK with status 200 is treated as a successful login
- `xmessage_ProcessMessage` (0x160BC): `To == own MAC` is the only check before an application callback runs
- `ExecuteTaskAPP_RecvCB` (0xCB0C) -> `xmessage_Util_ExecuteWaitFullResult` (0x18A3C) -> `popen()`
- Also reachable through the same trust decision: `UpgradeFirmwareAPP_RecvCB` (0xC1D0), which fetches the image from the URL in attribute 13 with `GET ... HTTP/1.0` over plain TCP and writes it to `/tmp/firmware.bin`.

### Proof of Concept and Reproduction

`poc.py` impersonates the signal server. It generates a self-signed certificate, accepts the agent's TLS connection, answers the two-step login (401 challenge, then 200) and sends one ExecuteTask request with the command given on the command line (`id` by default). The output of the command arrives in the ACK and is printed. The script holds no key or credential: the challenge it sends is a constant and the agent's answer is not examined.

1. The camera runs firmware 1.08.8707 and has been set up with a mydlink account.
2. Make the camera resolve `signal.mydlink.com` to the machine that runs the script (spoofed DNS reply, ARP spoofing plus a DNS answer, or a rogue gateway). The agent resolves the name through the ordinary resolver and reconnects on its own.
3. On that machine: `python3 poc.py` (needs Python 3, the `openssl` command and permission to bind TCP 443; `--command` selects another command, `--port` another port).

Expected output (camera address and MAC replaced by placeholders):

```
[11:46:53] fake signal server listening on <poc-ip>:443, waiting for the camera
[11:46:54] TLS session with ('<camera-ip>', 38226): TLSv1, cipher RC4-SHA (no CA trusts this certificate)
[11:46:54] <- agent: request seq=0 code=0 token=00000000 from=<mac> to=407edfb0-cbd5-4b5b-be63-2b3b632b0cc1 attrs=[(2, 37), (1, 13)]
[11:46:54] -> agent: ACK 401 (challenge)
[11:46:55] <- agent: request seq=256 code=0 token=6b81cbfa from=<mac> attrs=[(1, 13)]
[11:46:55] -> agent: ACK 200 (authenticated)
[11:46:56] -> agent: ExecuteTask request, command 'id'
[11:46:57] <- agent: response seq=512 code=200 token=00000000 from=<mac> to=407edfb0-cbd5-4b5b-be63-2b3b632b0cc1 app=34071609-2412-8890-6954-585099540460 attrs=[(2, 37), (3, 37), (22, 4), (6, 10), (10, 10), (11, 11), (29, 11), (20, 3), (21, 4), (27, 5), (1, 13)]
[11:46:57] <- agent: ACK, tag 12 (24 bytes) = command output
[11:46:57] ---- command output returned by the camera ----
uid=0(root) gid=0(root)
-----------------------------------------------
[11:46:57] -> agent: ExecuteTask request CMD=EXIT_LOOP
```

The command runs as root because `/opt/signalc` runs as root. Nothing on the camera is changed by the default command.

### Observed Results and Evidence

Recorded on 2026-12-12 against the stock image. The firmware's own `init` and boot sequence were run in an emulated ARM environment (Linux user namespaces, QEMU user mode, one small `LD_PRELOAD` shim standing in for the missing NOR flash and clock hardware). No file of the image was changed except `/usr/local/sbin/reboot`, which is a no-op stub in the emulation (the original is kept beside it); nothing in the path below calls it. The camera's `info.cgi` reported `model=DCS-1100L`, `version=1.08`, `build=8707`. The PoC ran in a separate network namespace reachable from the camera, and the name `signal.mydlink.com` was pointed at it through the camera's hosts file, which its resolver reads before DNS - the same effect as a spoofed DNS answer. Each round used a freshly started agent and a new TLS session.

| Run | Camera state | Certificate | Command | Result |
|---|---|---|---|---|
| control A | factory state, name not redirected | none | none | agent running for 25 s, no TCP connection at all |
| control B | name redirected, no mydlink account | self-signed, `CN=signal.mydlink.com` | `id` | handshake and login accepted (`Auth Success`, then `Register Bit is 0 , enter FactoryDefaultMode`), request ends in the default handler (`Can't find message [67028270-...]`), connection closed by the agent, no output |
| 1 | account set up | self-signed, `CN=signal.mydlink.com` | `id` | `uid=0(root) gid=0(root)` returned in the ACK |
| 2 | account set up | self-signed, `CN=signal.mydlink.com` | `uname -a` | 110 bytes returned (kernel string of the emulated system) |
| 3 | account set up | self-signed, `CN=attacker.example` | `id` | `uid=0(root) gid=0(root)` returned in the ACK |

3 of 3 rounds returned the command output. The agent's own log (its standard output, which is flushed when the process exits) shows the same sequence in every round:

```
signalc:   600: xmessage_Application_DefaultAPP_TimerCB(): SSL_connect() return [1]
signalc:   446: xmessage_Application_DefaultAPP_CB(): Auth Success
signalc:  1073: System_CB(): Get ID8 From Server : [poc]
signalc:   339: xmessage_ProcessMessage(): Msg MAC [02D111001100] , MyMAC [02D111001100]
signalc:   354: xmessage_ProcessMessage(): Find APP [67028270-5107-0358-2462-666989318360] , pass message to handler
signalc:   2615: ExecuteTaskAPP_RecvCB(): Execute Command , CMD = [id]
signalc:   2618: ExecuteTaskAPP_RecvCB(): xmessage_Util_ExecuteWaitFullResult(id) = uid=0(root) gid=0(root)
signalc:   813: main(): ExitLoop = 1
```

The last line comes from a second request (`CMD=EXIT_LOOP`) that the script sends afterwards so that the agent terminates and flushes its log; the agent had also stored the account fields of the forged ACK (`username=poc`, `portal_url=http://portal.invalid/`).

Emulation notes: the session used RC4-SHA because the AES of this image runs on the SoC's crypto engine, which the emulator does not have; the certificate handling does not depend on the cipher, and round 3 with a certificate for an unrelated name was accepted in the same way. The redirection through the hosts file and the account flag (set with the camera's own TinyDB entry) stand for a spoofed DNS answer and for a camera that was set up with an account; nothing else was arranged. The firmware upgrade path was not executed.

### Impact

An attacker who can intercept or redirect the camera's connection to its cloud service gets arbitrary command execution as root on the camera: full access to the video stream and stored credentials, the web configuration and any credentials the camera holds (Wi-Fi key, mydlink account, e-mail or FTP settings), and a foothold inside the local network. No user interaction, no credential and no previous knowledge of the device are needed; the MAC address that authenticates the packets to the camera is sent by the camera itself in its first packet. On the same trust decision the attacker can push a firmware image over plain HTTP.

### CWE and CVSS

- CWE: CWE-295: Improper Certificate Validation (secondary: CWE-347: Improper Verification of Cryptographic Signature - server commands carry nothing to verify)
- CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H (5.9) - an on-path or DNS-spoofing position is required (AC:H); scored conservatively.

### Related CVEs / Novelty Analysis

- NVD keyword searches (2026-12-12) for `signalc`, `signal.mydlink.com`, `xmessage` and `ExecuteTask` return no entry; `DCS-1100L` returns only the 2013 web interface and RTSP issues (CVE-2013-1599 to CVE-2013-1603).
- CVE-2025-55581 (DCS-825L) concerns the same agent family but a different defect: the watchdog script restarts `dcp` and `signalc` without integrity checks and needs filesystem access. No entry describes the missing server authentication of the agent.
- The team repository entries for this firmware (DCS1100-F1 to F4, DCS1130L-F1 to F3) cover the web server, `mfg_search` and `finderd`; none concerns the cloud agent.
- DCS-1100L and DCS-1130L share the image, so the same defect is reported once per product directory.

### Suggested Remediation

- Verify the server in `/opt/signalc`: load a CA bundle, enable `SSL_VERIFY_PEER`, check the host name and refuse to continue the protocol when `SSL_connect()` or the verification fails.
- Authenticate server-to-camera commands with a key bound to the device or account (HMAC or signature) and verify it before any application callback runs; a destination address is not an authenticator.
- Remove the ExecuteTask application and the plain-HTTP firmware download from production firmware, and accept only signed images.

### Disclosure Status

- CVE: CVE-TBD
- Vendor notification: handled by the team (reported to the vendor: yes)
- Advisory URL: placeholder until the public repository is created
