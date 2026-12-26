# [CVE-TBD] D-Link DIR-878 A1 1.20B05 Command Injection (CWE-78)

## VulDB Submission Fields

- Vendor: D-Link
- Product: DIR-878 A1
- Version or Commit: 1.20B05
- Vulnerability: Command Injection (CWE-78)
- Advisory / Exploit URL: replace this with the URL of this directory after copying it to your public repository
- Description:

```
An unauthenticated OS command injection vulnerability was discovered in D-Link DIR-878 (REV A) firmware v1.20B05. The HNAP action SetSysEmailSettings stores the caller-supplied AccountName value verbatim into the NVRAM key SysLogMail_Auth_Name without any character validation, and the EmailFrom value after a check that only requires the presence of "@" and "." characters. A separate program, the rc service manager (bin/rc), later reads these NVRAM keys inside start_SysLogMail and builds the string "sendmail -f <SysLogMail_From> -H <SysLogMail_Auth_Name>:<password>@<smtp>:<port> -S -w 60 -h <host> < /tmp/MailEnvelop &", which it passes to twsystem(), i.e. /bin/sh -c, running as root. Because the stored value is interpolated into a shell command line without quoting, a value such as "x;id>/tmp/marker;#" executes an arbitrary command as root. The write and the execution happen in different programs at different times: the HTTP request only persists state, while execution requires the device-side mail event, which start_SysLogMail gates on wan_wan0_status being "CONNECTED" (a state only the WAN link-up path sets) plus a non-empty /var/log/messages. On a real deployment the payload therefore fires when the router itself runs the scheduled syslog mail job (crond invokes schedule_event syslog_event_start) or when the mail is sent on log-full/WAN-up. Reproduction: POST the SetSysEmailSettings request with AccountName "x;id>/tmp/marker;#" to /HNAP1/?GetCAPTCHAsetting without any credentials, wait for the WAN to be connected and for the syslog mail job to run, and /tmp/marker appears owned by root; sending the same request to /HNAP1/ without the query-string suffix returns 401 and stores nothing. The request returns an ERROR result because the account password is not decryptable in an unauthenticated session, yet the AccountName value has already been committed to NVRAM before that validation step, so the attacker sees an error while the state is poisoned. This yields unauthenticated remote code execution as root from the adjacent network. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (8.8).
```

---

## Technical Disclosure

### Summary

D-Link DIR-878 (REV A) firmware 1.20B05 contains an unauthenticated OS command
injection. The HNAP handler `SetSysEmailSettings` in `bin/prog.cgi` writes
caller-controlled strings into NVRAM without character validation. The rc
service manager (`bin/rc`) later consumes those values and pastes them into a
`sendmail` command line that it executes through `twsystem()` (a `/bin/sh -c`
wrapper) as root.

The defect spans two programs and is only reachable after a device-side event,
so a request that satisfies the input constraints alone does not execute
anything: it merely stores the payload. The command runs when rc runs the
syslog-mail job, which is gated on WAN state and on the log file being
non-empty.

### Affected Product and Firmware

- Vendor: D-Link
- Product: DIR-878 (REV A / A1)
- Firmware: 1.20B05 (image `DIR_878_FW120B05.BIN`,
  SHA-256 `22724f7e1978f1eeb8567ccc80dd9ca7bc4647ccb6f850d48bd4d2162bdccf7e`)
- Architecture: MIPS32 little-endian, uClibc 0.9.33.2

### Vulnerability Details and Root Cause

Two independent defects combine into one exploitable chain.

**(1) Missing validation of the stored value (`bin/prog.cgi`,
`SetSysEmailSettings`).** The handler copies `SetSysEmailSettings/AccountName`
into `SysLogMail_Auth_Name` after checking only that the string is non-empty:

```c
v10 = (_BYTE *)webGetVarString(a1, (int)"SetSysEmailSettings/AccountName");
if ( !*v10 )
  return WebsSetResponseResult(a1, 0);
nvram_safe_set("SysLogMail_Auth_Name", v10);
```

No character set, length or shell-metacharacter check is applied. The `EmailFrom`
field is checked by `MAIL_CheckEmail` in `lib/librcm.so`, whose entire logic is:

```c
v1 = strlen(a1);
if ( v1 && v1 < 129 && strchr(a1, 64) )
    return strchr(a1, 46) != 0;   /* 64 = '@', 46 = '.' */
return 0;
```

so any string containing `@` and `.` and shorter than 129 bytes is accepted,
including `a@b.co;id>/tmp/marker;#`.

Both values are committed with `nvram_safe_set()` *before* the handler validates
`AccountPassword` (which must decrypt with the session private key). An
unauthenticated caller therefore cannot supply a decryptable password, the
handler returns `ERROR`, but the injected `AccountName`/`EmailFrom` state has
already been persisted.

**(2) Unquoted interpolation into a shell command (`bin/rc`,
`start_SysLogMail`).** The service manager builds and runs:

```c
v5 = nvram_safe_get("SysLogMail_From");
v6 = nvram_safe_get("SysLogMail_Auth_Name");
v7 = nvram_safe_get("SysLogMail_Auth_Password");
v8 = nvram_safe_get("SysLogMail_SMTPServerAddress");
v9 = nvram_safe_get("SysLogMail_SMTPServerPort");
sprintf(v33,
  "sendmail -f %s -H %s:%s@%s:%s -S -w %s -h %s < %s &",
  v5, v6, v7, v8, v9, v18, v17, "/tmp/MailEnvelop");
twsystem(v33, 1);          /* -> /bin/sh -c */
```

Every `%s` is attacker-controlled NVRAM content and none is quoted or escaped,
so a stored value containing `;` yields arbitrary root commands. The same
`sprintf` also writes into a fixed-size stack buffer, which is a secondary
overflow primitive, but the command injection is the primary impact.

### Vulnerable Component / Function / Call Chain

```
POST /HNAP1/?GetCAPTCHAsetting                     (lighttpd, no credentials)
  SOAPAction: SetSysEmailSettings
    bin/prog.cgi  main()  ->  HNAP dispatch
      SetSysEmailSettings handler (sub_4354A4)
        nvram_safe_set("SysLogMail_Auth_Name", AccountName)      <= state write
        nvram_safe_set("SysLogMail_From", EmailFrom)
        serviceApply(1, 0x28) -> notify_rc("start_email")        (async request)

... later, device side ...

bin/rc  start_SendLog  ->  start_SysLogMail (sub_44FC1C)
  gate: nvram_safe_get("wan_wan0_status") == "CONNECTED"
  gate: access("/var/log/messages") == 0 and size > 0
  sprintf("sendmail -f %s -H %s:%s@%s:%s ...", From, AuthName, ...)
  twsystem(cmd, 1)                                            <= sink, root
```

`start_SendLog` is reached from `rc`'s `schedule_event` dispatcher
(`get_event_id_by_str("syslog_event_start") == 9`), which crond invokes as
`/tmp/schedule/schedule_event syslog_event_start` at the configured minute.

### State Dependency Analysis

| Item | Value |
|---|---|
| State variables | `SysLogMail_Auth_Name`, `SysLogMail_From`, `SysLogMail_Enable`, `SysLogMail_Auth_Enable`, `wan_wan0_status` |
| Storage | NVRAM (flash-backed key/value store) |
| Writer (payload) | `bin/prog.cgi`, `SetSysEmailSettings` handler, driven by the HTTP request |
| Writer (gate) | `bin/rc` WAN bring-up path, which sets `wan_wan0_status` to `CONNECTED` |
| Reader | `bin/rc`, `start_SysLogMail` (via `start_SendLog` / `schedule_event`) |
| Read timing | when the syslog mail job runs (scheduled event, WAN event, or log-full) |
| Effect timing | same call: `twsystem()` executes immediately in the reader's context |
| Gate | `wan_wan0_status == "CONNECTED"` and `/var/log/messages` non-empty |
| Sink | `twsystem()` -> `/bin/sh -c "sendmail ... <payload> ..."` as root |

The HTTP handler and the shell sink live in different binaries and different
process lifetimes. The request cannot set `wan_wan0_status`: only the WAN
link-up code path in `rc` writes `CONNECTED`, and the mail job is only invoked
by the service manager.

### Why Parameter Constraints Are Insufficient

Sending a well-formed `SetSysEmailSettings` request satisfies every input
constraint the handler imposes (valid `EmailFrom` shape, numeric port, boolean
flags) and stores the payload, but executes no command. The vulnerable
`sendmail` line is not in `prog.cgi` at all; it exists only in `rc`, and `rc`
reaches it only when the mail job runs *and* `wan_wan0_status` is `CONNECTED`.
With the WAN down (or before the device has brought the WAN up), the reader
returns early and the stored payload stays inert. The requirement is therefore
a device state plus timing, not a different request parameter.

### Required Operation Sequence

1. Store state: unauthenticated `SetSysEmailSettings` request that writes the
   payload into `SysLogMail_Auth_Name` (or `SysLogMail_From`) and enables
   `SysLogMail_Enable` / `SysLogMail_Auth_Enable`.
2. Device event: the WAN link comes up, so `rc` sets `wan_wan0_status` to
   `CONNECTED` (on a deployed router this is the normal operating state).
3. Reader execution: `rc start_SendLog` runs (crond fires
   `schedule_event syslog_event_start`, or the log-full/WAN-up mail path), the
   unquoted string is pasted into the `sendmail` command line and executed.

Steps 2 and 3 are performed by the device, not by the attacker's request.

### Counterfactual Validation

Each case was run three times in an isolated rehosted image; the marker file is
created by the injected command and only ever exists in case B.

| Case | WAN state | Request | Mail event | Result |
|---|---|---|---|---|
| A | absent | sent | not run | no marker (payload stored, never executed) |
| B | `CONNECTED` | sent | run | **marker created, root** |
| C | `CONNECTED` | not sent | run | no marker (nothing stored) |
| D | `CONNECTED` | sent | not run | no marker (reader never runs) |

Observed reader command line in case B:

```
/bin/sh -c "sendmail -f a@b.co -H x;id>/tmp/pwned_marker;#:@smtp.test.com:25 -S -w 60 -h smtpClient < /tmp/MailEnvelop &"
```

### Authentication Requirements and Attack Conditions

- No credentials are required because the HNAP dispatcher's authentication check
  can be skipped by appending the `?GetCAPTCHAsetting` query string to the POST
  target while keeping the `SetSysEmailSettings` SOAPAction (the same
  authentication-bypass class as CVE-2020-15633). Without that suffix the same
  request returns HTTP 401 and writes nothing.
- Attack surface: the web management interface on the LAN (adjacent network).
- The device must reach the mail-send path: WAN up and a non-empty system log,
  which is the normal state of a deployed router.

### Proof of Concept and Reproduction

`poc-request.txt` contains the request. Send it from the LAN to the router's web
interface, then let the router run its own syslog mail job (scheduled event or
log-full), after which the injected command's side effect appears.

### Observed Results and Evidence

- The unauthenticated request returns HTTP 200 with
  `<SetSysEmailSettingsResult>ERROR</SetSysEmailSettingsResult>` (the password
  step fails) while the payload is already stored.
- The same request without `?GetCAPTCHAsetting` returns HTTP 401 and stores
  nothing.
- In case B the reader executed the command line quoted above and the
  injected command created its file as root (`-rw-r--r-- 1 root root`).

### Security Impact

Unauthenticated adjacent-network attackers obtain arbitrary command execution
as root on the router. This allows full device compromise: credential and
configuration disclosure, persistent modification of firmware/boot state,
traffic interception, and use of the router as a pivot into the LAN.

### CWE and CVSS Vector

- CWE-78: Improper Neutralization of Special Elements used in an OS Command
- CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (8.8)

### Related CVEs / Novelty Analysis

- CVE-2020-15633 (HNAP authentication bypass) is a precondition only.
- CVE-2025-60672 documents the same *pattern* for `SetDynamicDNSSettings` in
  firmware FW101B04 (a different NVRAM variable, a different `rc` function and
  a different sink). This report is a distinct defect: different state
  variables, different reader function (`start_SysLogMail`), different
  validation routine (`MAIL_CheckEmail`) and an independent fix.
- CVE-2022-46568 covers a stack overflow in the same HNAP handler but in the
  `AccountPassword` parameter of an unrelated firmware build; the root cause and
  the affected program differ.
- The six previously published DIR-878 1.20B05 issues in this repository are
  memory-safety/path-traversal defects in `prog.cgi`; none of them involves
  `rc`, NVRAM-to-shell data flow or command execution.

### Suggested Remediation

- Quote or shell-escape every NVRAM value that is interpolated into a command
  line; prefer `execv()`-style argument arrays over `twsystem()`.
- Validate `AccountName` and `EmailFrom` against a strict allowlist and reject
  shell metacharacters.
- Validate all fields before writing any of them to NVRAM, so a failed request
  cannot leave partial state behind.
- Enforce authentication before dispatch on every HNAP action and do not let
  the query string influence the authorization decision.

### Disclosure Status

Reported to the vendor: yes
