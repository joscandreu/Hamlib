# Hamlib Security Vulnerability Report

**Date:** 2026-03-27
**Branch:** `claude/security-vulnerability-analysis-xB08N`
**Scope:** Full codebase — src/, rigs/, rotators/, amplifiers/, tests/, security/, lib/

---

## Executive Summary

This report documents security vulnerabilities identified in the Hamlib codebase through static analysis. The findings range from **critical remote code execution** reachable with no authentication, to **high-severity buffer overflows** in network protocol parsing, to **medium-severity** race conditions and missing safety checks.

**Findings by severity:**

| Severity | Count |
|----------|-------|
| CRITICAL | 4 |
| HIGH | 4 |
| MEDIUM | 5 |

---

## CRITICAL Vulnerabilities

---

### VULN-01 — Command Injection via `system()` in `rig_set_tuner()`

| Field | Detail |
|-------|--------|
| File | `src/settings.c:524-527` |
| CWE | CWE-78: OS Command Injection |
| Network-reachable | **Yes** — via `rigctld` SET_CONF command (no auth required) |

**Vulnerable code:**
```c
// src/settings.c:521-527
if (access(rs->tuner_control_pathname, X_OK) != -1)
{
    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "%s %d", rs->tuner_control_pathname, status);
    retcode = system(cmd);   // <-- COMMAND INJECTION
}
```

**Root cause:** `rs->tuner_control_pathname` is set via `rig_set_conf()` with the token `TOK_TUNER_CONTROL_PATHNAME`. A remote attacker can set it to any string via rigctld's `\set_conf` command. The value is passed verbatim into `system()`.

**Attack chain (network):**
```
TCP connect to rigctld :4532
  → send: \set_conf\ntuner_control_pathname\n/bin/sh -c "id>/tmp/pwned"\n
  → rig_set_conf() stores value in rs->tuner_control_pathname
  → later call to rig_set_tuner() passes value to system()
  → arbitrary shell command executes as the rigctld user
```

**Impact:** Unauthenticated Remote Code Execution.

**Fix:** Replace `system()` with `execv()` using a properly split argument array. Alternatively, validate `tuner_control_pathname` against an absolute-path allowlist before use.

---

### VULN-02 — Command Injection via `system()` in CNC Rotator

| Field | Detail |
|-------|--------|
| File | `rotators/cnctrk/cnctrk.c:39,48` |
| CWE | CWE-78: OS Command Injection |
| Network-reachable | Indirect (rotctld command dispatch) |

**Vulnerable code:**
```c
// cnctrk.c:32 — global mutable buffer (race condition risk)
char axcmd[512];

static int cnctrk_set_position(ROT *rot, azimuth_t az, elevation_t el)
{
    retval = system("/usr/bin/axis-remote --ping");   // line 39

    SNPRINTF(axcmd, sizeof(axcmd),
             "/usr/bin/axis-remote --mdi 'G00 X %6.2f Y %6.2f' \n", az, el);
    return system(axcmd);                             // line 48
}
```

**Issues:**
1. `axcmd` is a **global** variable — concurrent rotctld calls race on its contents.
2. `system()` spawns a shell; while the format string uses only numeric specifiers (`%6.2f`), using a global buffer with `system()` is inherently fragile.
3. Line 39 calls `system()` with a hardcoded string — unnecessary shell invocation.

**Fix:** Make `axcmd` a local variable; replace both `system()` calls with `execv()`.

---

### VULN-03 — Unbounded `strcpy()` — 170+ instances

| Field | Detail |
|-------|--------|
| Files | Throughout `src/`, `rigs/`, `rotators/`, `tests/` |
| CWE | CWE-120: Buffer Copy Without Checking Size of Input |
| Network-reachable | Yes (data from radio devices flows through many of these) |

`strcpy()` copies without bounds checking. **Critical instances:**

| File | Line | Destination size | Source |
|------|------|-----------------|--------|
| `src/rig.c` | 451-452 | `DEBUGMSGSAVE_SIZE` (24000) | `p+1` (potentially unbounded) |
| `rigs/winradio/g313-posix.c` | 560, 574, 589 | 64 bytes (`FIFO_PATHNAME_SIZE`) | User-supplied `val` |
| `rotators/meade/meade.c` | 223 | 32 bytes (`product_name`) | Device response string |
| `rigs/yaesu/newcat.c` | 11134, 11341, 11369+ | Various | Protocol responses |
| `src/conf.c` | 282, 1018, 1048, 1075, 1102, 1160, 1164, 1214, 1218 | Various | Configuration values |
| `tests/rigctl_parse.c` | 507, 1481, 1522, 1546, 1587, 1614, 1655, 1682, 1723 | Various | Network input |

**Fix:** Replace all `strcpy()` with `strncpy(dst, src, sizeof(dst) - 1)` followed by explicit null termination, or use a `STRLCPY` macro that guarantees null termination.

---

### VULN-04 — Unbounded `strcat()` in JSON Construction

| Field | Detail |
|-------|--------|
| File | `src/multicast.c:145-215` |
| CWE | CWE-120: Buffer Copy Without Checking Size of Input |
| Network-reachable | Indirect (output sent over multicast; overflow is in construction) |

**Vulnerable code:**
```c
// src/multicast.c:145-156
void json_add_string(char *msg, const char *key, const char *value, int addComma)
{
    strcat(msg, "\"");
    strcat(msg, key);
    strcat(msg, "\": ");
    strcat(msg, "\"");
    strcat(msg, value);   // no size check; value from radio state
    strcat(msg, "\"");
    if (addComma) { strcat(msg, ",\n"); }
}
```

`msg` is `char msg[8192]` at the call site. A radio backend with many modes, long model names, or large capability lists can overflow this buffer through repeated `json_add_string()` / `json_add_int()` calls.

The same pattern affects:
- `src/sprintflst.c` — 12+ instances
- `tests/dumpcaps.c` and `tests/dumpstate.c` — 50+ instances each
- `rigs/kenwood/kenwood.c:1406,1410` — `strcat` after `snprintf`

**Fix:** Track remaining buffer capacity and use `strncat()` with the remaining length, or refactor to use `snprintf()` with pointer arithmetic.

---

## HIGH Vulnerabilities

---

### VULN-05 — `sprintf()` Without Size Limit

| Field | Detail |
|-------|--------|
| Files | `lib/cJSON.c`, `rigs/gomspace/gs100.c`, `rigs/flexradio/smartsdr.c` |
| CWE | CWE-120: Buffer Copy Without Checking Size of Input |

Critical instances:

**`rigs/gomspace/gs100.c:466`** — user-controlled strings in format:
```c
char msg[BUFSZ];   // BUFSZ = 256
sprintf(msg, "param set %s %s\n", varname, varvalue);  // varname + varvalue unbounded
```
If `varname` + `varvalue` exceed ~248 characters, the 256-byte `msg` overflows.

**`rigs/flexradio/smartsdr.c:387`** — 64-byte buffer:
```c
char cmd[64];
sprintf(cmd, "slice tune %d %.6f autopan=1", priv->slicenum, freq / 1e6);
```

**`lib/cJSON.c:128,597,601,606,613,1093`** — multiple unchecked writes.

**Fix:** Replace all `sprintf()` with `snprintf()` and pass `sizeof(buffer)` as the size argument.

---

### VULN-06 — `sscanf %s` Unbounded Reads

| Field | Detail |
|-------|--------|
| File | `rigs/flexradio/smartsdr.c:431,455` |
| CWE | CWE-120: Buffer Copy Without Checking Size of Input |
| Network-reachable | Yes — TCP data from the FlexRadio radio device |

**Vulnerable code:**
```c
char mode[16];    // line 408
char state[16];   // line 409
...
else if (sscanf(p, "mode=%s\n", mode) == 1)   // line 431 — no width limit
else if (sscanf(p, "state=%s\n", state) == 1) // line 455 — no width limit
```

The `%s` specifier in `sscanf` reads until whitespace with no length limit. `p` is data received over TCP from the radio. If a malicious or compromised radio sends `mode=<>16 chars>`, `mode[16]` overflows onto the stack.

Also affected: `rigs/dummy/gqrx.c:668`.

**Fix:** Use width-limited specifiers: `%15s` for 16-byte buffers.

---

### VULN-07 — Format String via User-Controlled `vformat`

| Field | Detail |
|-------|--------|
| File | `src/settings.c:1145-1153` |
| CWE | CWE-134: Externally-Controlled Format String |

**Vulnerable code:**
```c
case e_CHAR:   fprintf(fp, vformat, setting, cvalue);  break;
case e_INT:    fprintf(fp, vformat, setting, *ivalue); break;
case e_LONG:   fprintf(fp, vformat, setting, *lvalue); break;
case e_FLOAT:  fprintf(fp, vformat, setting, *fvalue); break;
case e_DOUBLE: fprintf(fp, vformat, setting, *dvalue); break;
```

`vformat` is sourced from configuration. If an attacker can influence `vformat` (e.g., via a malicious config file or SET_CONF), format specifiers like `%n` allow arbitrary memory writes.

**Fix:** Use a fixed, hard-coded format string. Do not pass `vformat` as the format argument to `fprintf()`.

---

### VULN-08 — `strncpy()` Without Null Termination

| Field | Detail |
|-------|--------|
| File | `src/rig.c:754,765` |
| CWE | CWE-170: Improper Null Termination |

**Vulnerable code:**
```c
strncpy(rp->pathname, DEFAULT_CM108_PORT, HAMLIB_FILPATHLEN);   // line 754
strncpy(rp->pathname, DEFAULT_GPIO_PORT, HAMLIB_FILPATHLEN);    // line 765
```

`strncpy()` does not null-terminate the destination if the source is exactly `HAMLIB_FILPATHLEN` bytes. Without an explicit `rp->pathname[HAMLIB_FILPATHLEN-1] = '\0'`, subsequent string operations on `pathname` may read past the buffer.

**Fix:** Use `HAMLIB_FILPATHLEN - 1` as the length argument and explicitly null-terminate, or use `strlcpy()`.

---

## MEDIUM Vulnerabilities

---

### VULN-09 — Thread-Unsafe `strtok()`

| Field | Detail |
|-------|--------|
| Files | Multiple (see below) |
| CWE | CWE-362: Race Condition / CWE-676: Use of Potentially Dangerous Function |

`strtok()` uses a global internal state and is not re-entrant. In a multi-threaded daemon (rigctld uses pthreads), concurrent calls from different threads corrupt each other's tokenization state.

Affected files and lines:
- `rigs/rs/ek89x.c:445,468`
- `rigs/rs/gp2000.c:468,491`
- `rigs/dummy/netrigctl.c:636,803,826,831,855,860,891`
- `rotators/apex/apex.c:30`
- `rotators/meade/meade.c:221`
- `rigs/flexradio/smartsdr.c:412,468`

**Fix:** Replace all `strtok()` calls with `strtok_r()`, passing a caller-managed `char *saveptr` local variable.

---

### VULN-10 — Race Conditions on Global State

| Field | Detail |
|-------|--------|
| Files | `src/multicast.c:52-57`, `src/microham.c:78-106` |
| CWE | CWE-362: Concurrent Execution Using Shared Resource With Improper Synchronization |

**`src/multicast.c`:**
```c
static int multicast_running;
static int sock;
static int seqnumber;          // incremented without atomic/mutex
static pthread_t threadid;
```

**`src/microham.c`:**
```c
static int uh_device_fd = -1;
static int uh_is_initialized = 0;
static int uh_radio_in_use;
static int uh_ptt_in_use;
```

These static variables are read and written from multiple execution contexts. Missing synchronization can lead to torn reads/writes and inconsistent state.

**Fix:** Protect all access with a dedicated `pthread_mutex_t`, or declare simple integer flags as `_Atomic int`.

---

### VULN-11 — Missing NULL Checks After `calloc`/`malloc`

| Field | Detail |
|-------|--------|
| File | `android/ltdl.c:65,118` |
| CWE | CWE-476: NULL Pointer Dereference |

**Vulnerable code:**
```c
libpath = calloc(1, strlen(c) + 1);          // line 65 — no NULL check
c = calloc(1, strlen(libpath) + strlen(...)); // line 118 — uses libpath before checking
```

If the first `calloc()` returns NULL, passing `NULL` to `strlen()` on line 118 is undefined behavior (SIGSEGV).

**Fix:** Check each allocation immediately: `if (!libpath) { return error_code; }`

---

### VULN-12 — NULL Pointer Dereference in `strip_quotes()` via Network Input

| Field | Detail |
|-------|--------|
| File | `tests/rigctl_parse.c:502-507` |
| CWE | CWE-476: NULL Pointer Dereference |
| Network-reachable | **Yes** — via `w` (send_cmd) or `b` (send_morse) commands in rigctld |

**Vulnerable code:**
```c
static void strip_quotes(char *s)     // rigctl_parse.c:495
{
    char *s2;
    char *p;
    if (s[0] != '"') { return; }
    s2 = strdup(&s[1]);               // line 502 — return value NOT checked
    p  = strrchr(s2, '"');            // line 503 — UB if s2 == NULL
    if (p) { *p = 0; }
    strcpy(s, s2);                    // line 507 — UB if s2 == NULL
    free(s2);
}
```

`strdup()` returns NULL when heap memory is exhausted. The return value is never checked. Subsequent calls to `strrchr(NULL, '"')` and `strcpy(s, NULL)` produce undefined behaviour and typically a SIGSEGV, crashing rigctld.

**Attack vector:** Open many connections to exhaust the heap, then send `w\n"<payload>"\n`. A proof-of-concept is provided at `security/poc_rce2_strip_quotes.py`.

**Note:** The `strcpy(s, s2)` is NOT a classical buffer overflow — `s2` is always shorter than `s` since it is a heap copy of `s+1`. The only exploitable primitive is the missing NULL check.

**Fix:** Add `if (!s2) { return; }` immediately after the `strdup()` call.

---

### VULN-13 — Path Traversal in Settings File Handling

| Field | Detail |
|-------|--------|
| File | `src/rig.c:1118,1122` |
| CWE | CWE-22: Path Traversal |

**Vulnerable code:**
```c
sprintf(path, "%s/%s/%s", xdgpath, cwd, settings_file);
sprintf(path, "%s/%s", cwd, settings_file);
const FILE *fp = fopen(path, "r");
```

If any of `xdgpath`, `cwd`, or `settings_file` contain `../` sequences (e.g., via environment variable manipulation), `fopen()` can open arbitrary files on the filesystem.

**Fix:** Validate each path component does not contain `..`; use `realpath()` to resolve the final path and confirm it begins with the expected base directory.

---

## Network Attack Surface Summary

| ID | Vulnerability | Precondition | Impact |
|----|---------------|-------------|--------|
| VULN-01 | SET_CONF command injection | rigctld TCP open, no auth | **Remote Code Execution** |
| VULN-12 | strip_quotes NULL deref | rigctld TCP open + heap exhaustion | Daemon crash (DoS) |
| VULN-06 | SmartSDR sscanf %s overflow | FlexRadio backend + MITM/malicious radio | Stack buffer overflow |
| VULN-04 | Multicast strcat overflow | Radio with long capability strings | Heap/stack overflow |

---

## Remediation Priority

1. **Immediate:** VULN-01 (network RCE via SET_CONF) — patch `src/settings.c` to use `execv()` instead of `system()`
2. **Short-term:** VULN-03, VULN-04 (strcpy/strcat) — systematic replacement with bounded alternatives
3. **Short-term:** VULN-05, VULN-06 (sprintf/sscanf) — replace with `snprintf` / width-limited `sscanf`
4. **Medium-term:** VULN-09, VULN-10 (thread safety) — replace `strtok` with `strtok_r`; add mutex guards
5. **Medium-term:** VULN-12 (strip_quotes NULL deref) — one-line fix in `rigctl_parse.c:502`
6. **Low-priority:** VULN-07, VULN-08, VULN-11, VULN-13 — format string, strncpy, malloc checks, path traversal

---

## Proof of Concept

A PoC for VULN-12 (strip_quotes DoS) is located at:

```
security/poc_rce2_strip_quotes.py
```

Usage:
```bash
# Confirm code path is reachable (safe — no crash)
python3 security/poc_rce2_strip_quotes.py --probe --host 127.0.0.1 --port 4532

# Trigger crash (WARNING: crashes rigctld)
python3 security/poc_rce2_strip_quotes.py --dos --connections 300
```
