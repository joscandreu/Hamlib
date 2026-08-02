# Hamlib Security Analysis

Assessment of the Hamlib tree at commit `e08e397`. Every finding below was
reached by reading the source; the ones marked **Confirmed** were additionally
reproduced against binaries built from this tree.

Threat model considered:

1. A network peer that can reach `rigctld` / `rotctld` (default listener is
   `INADDR_ANY:4532`, `tests/rigctld.c:138-139`).
2. A malicious, spoofed, or MITM'd radio on the other end of a network rig
   connection.
3. A local user sharing a host with a Hamlib process.

---

## 0. Relationship to the published upstream advisories

Two advisories are published against Hamlib/Hamlib, both reported by N0NB and
both audited against commit `2ba3c40` (2026-05-19), which predates this tree:

- **GHSA-gpcq-c37x-pr46** (2026-06-07) — `send_raw` stack OOB write plus
  uninitialized memory disclosure.
- **GHSA-f72v-7gmh-m9mj** (2026-06-12) — three bundled findings:
  `read_string_generic()` overflow, `rigctld` auth bypass, weak password
  handling.

Both advisories still list "Patched versions: None," but the underlying defects
are largely repaired in this tree. Verified directly against the code and
history:

| Advisory finding | Status at `e08e397` | Evidence |
| --- | --- | --- |
| `send_raw` OOB write `buf[buf_len + 1]` | **Fixed** — now `buf[buf_len - 1]`, plus a `val < buf_len - 1` bounds check | `a3a7f00` (2026-06-06) |
| `rig_send_raw` uninit disclosure via `memcpy(reply, buf, reply_len - 1)` | **Fixed** — now `memcpy(reply, buf, nbytes)` | `587f7bb` (2026-06-06) |
| `read_string_generic()` `rxmax = (rxmax - 1) * 5` expansion | **Fixed** — expansion deleted | `55366e1` (2026-06-12) |
| Auth bypass via process-global `is_passwordOK` | **Fixed** — state moved into per-connection `struct handle_data` | `55366e1` |
| Weak password: `strcmp()` timing oracle | **Fixed** — replaced with a padded constant-time loop | `11dbace` (2026-06-04) |
| Weak password: unsalted MD5, secret printed to stdout and written to disk | **Still present** | see finding 4 |

The important detail is in the auth-bypass fix. That commit rewrote the
conditional at `tests/rigctl_parse.c:1827` as:

```diff
-    if (use_password && !is_passwordOK && (cmd_entry->arg1 != NULL) && !preCmd)
+    if (use_password && !(connection ? connection->is_passwordOK : 0) && (cmd_entry->arg1 != NULL) && !preCmd)
```

It corrected the shared-state half of the expression and carried the
`(cmd_entry->arg1 != NULL)` clause across verbatim. That clause is an
independent bypass with a different root cause — it exempts commands by
*arity* rather than by privilege — and it is what finding 1 below describes.
The advisory's remediation does not address it, and `halt` remains reachable
without authentication on current HEAD.

Findings 1 and 4 therefore overlap the advisories' subject matter while
describing live gaps. Findings 2, 3, and 5 through 8 do not appear in either
advisory. Finding 3 is a distinct uninitialized-memory bug from the one in
GHSA-gpcq-c37x-pr46: that advisory concerns `rig_send_raw()`'s 200-byte reply
buffer, whereas finding 3 concerns `cmd_name[33]` in the `\command` parse path.
The 2026-07-27 parser-hardening commit `c0adbb2` ("bound command parser
inputs") touched neither `cmd_name` nor `pcmd`, and finding 3 reproduces under
Valgrind on this tree.

---

## 1. Authentication bypass in `rigctld` — Confirmed

**Severity: High** · `tests/rigctl_parse.c:1827` · CWE-306

The password gate is only evaluated when the dispatch-table entry has a
non-NULL `arg1`:

```c
if (use_password && !(connection ? connection->is_passwordOK : 0)
        && (cmd_entry->arg1 != NULL) && !preCmd)
```

`arg1` is the fifth member of `struct test_table` (`tests/rigctl_parse.c:129-148`)
and holds a *human-readable argument label*. It is NULL for every command that
takes no arguments — a property that has nothing to do with whether the command
is privileged. Those commands therefore reach their handler with no
authentication at all.

The most serious of them is `halt`, whose handler is an unconditional process
exit (`tests/rigctl_parse.c:5611-5617`):

```c
declare_proto_rig(halt)
{
    /* a bit rough, TODO: clean daemon shutdown */
    exit(0);
```

Reproduced against `rigctld -m 1 -t 4599 -A hunter2`: sending the single line
`\halt` on a fresh, unauthenticated connection terminated the listener and left
the port refusing connections. Any host that can open a TCP session to the
daemon can shut it down.

Full set of commands observed executing without authentication, versus controls
that were correctly rejected with `RPRT -19` (`RIG_ESECURITY`):

| Command | Result |
| --- | --- |
| `\halt` | daemon terminated |
| `\dump_caps`, `\dump_conf`, `\dump_state` | full rig/config disclosure |
| `\hamlib_version`, `\get_clock` | executed |
| `\stop_morse`, `\wait_morse`, `\stop_voice_mem` | executed — these command the radio |
| `\get_freq`, `\set_freq`, `\set_ptt`, `\send_cmd` | blocked (`RPRT -19`) |

So the bypass is not limited to information disclosure: `stop_morse` and
`stop_voice_mem` are transmit-path operations issued to the hardware by an
unauthenticated peer.

The gate should be driven by an explicit per-command privilege attribute rather
than inferred from the presence of an argument label. The existing `preCmd`
allowlist (`chk_vfo`, `VFO`, `Password`) already demonstrates the right shape —
the `arg1 != NULL` clause should simply be dropped so that everything not on
that allowlist requires authentication.

Note that this clause survived the fix for GHSA-f72v-7gmh-m9mj, which corrected
the shared-`is_passwordOK` bypass in the same expression. See section 0.

## 2. Stack buffer overflow in the SmartSDR driver — Confirmed

**Severity: High** · `rigs/flexradio/smartsdr.c:433,457` · CWE-121

`smartsdr_parse_S()` scans tokens out of a radio response into two 16-byte stack
buffers using `%s` with no field width:

```c
char mode[16];
char state[16];
...
else if (sscanf(p, "mode=%s\n", mode) == 1)
...
else if (sscanf(p, "state=%s\n", state) == 1)
```

The tokens come straight off the wire: `smartsdr_flush()` reads into
`char buf[8192]` and hands it to the parser whenever the first byte is `'S'`
(`smartsdr.c:194-220`). The parse runs during `rig_open()`, before any
application-level validation, so merely pointing Hamlib at a hostile endpoint is
enough.

Reproduced with a stub TCP server on `127.0.0.2:4992` answering
`S0|mode=AAAA…` (6000 bytes). Running
`rigctl -m 23005 -r 127.0.0.2 f` wrote all 6000 bytes into the 16-byte buffer —
the driver's own debug output echoed a 6000-character `mode` value back.
Compiling the identical pattern under AddressSanitizer classifies it precisely:

```
ERROR: AddressSanitizer: stack-buffer-overflow
WRITE of size 6001 at 0x7f222a400030 thread T0
    #2 __isoc99_sscanf
    #3 parse_S
  [32, 48) 'mode'   <== 16-byte object
  [64, 80) 'state'
```

The live run did **not** crash, which makes this worse rather than better: the
overflow silently corrupts adjacent frames. See finding 6 — the library is built
without stack canaries, so nothing detects the clobbered return address.

Fix by bounding the conversions (`%15s`) and checking token length before the
copy.

## 3. Uninitialized stack memory read and out-of-bounds write — Confirmed

**Severity: Medium** · `tests/rigctl_parse.c:834-840` · CWE-457, CWE-787

In the `\command` parsing path:

```c
char cmd_name[MAXNAMSIZ + 1], *pcmd = cmd_name;   /* 33 bytes */
if (scanfc(fin, "%c", pcmd) < 1) { ... return; }
retcode = fscanf(fin, name_format, ++pcmd);
if (retcode == 0 || retcode == EOF) { rig_debug(...); }   /* warns only */
while (*++pcmd);
*pcmd = '\0';
```

When `fscanf` fails, the failure is logged but not acted on, leaving
`cmd_name[1..32]` uninitialized. `while (*++pcmd);` then walks that garbage
looking for a NUL, and `*pcmd = '\0'` writes at wherever it stopped — past the
end of the 33-byte array if no NUL happens to lie within it. `cmd_name` is then
used as a string by `parse_arg()` and `rig_debug()`.

Reaching it takes two bytes: a backslash followed by whitespace, then EOF (the
`%s` conversion skips the whitespace and finds no token). Under Valgrind,
`rigctld` reports:

```
Conditional jump or move depends on uninitialised value(s)
   at rigctl_parse (rigctl_parse.c:838)
   by handle_socket (rigctld.c:1225)
 Uninitialised value was created by a stack allocation
   at rigctl_parse (rigctl_parse.c:711)
```

with the tainted value propagating into `strlen()` and `vsnprintf()` inside the
debug path (line 842). The write is a single zero byte at a
stack-contents-dependent offset, so this is a robustness/disclosure problem
rather than a clean control-flow hijack — but it is remotely reachable and
trivially triggered. The `fscanf` failure should return `RIGCTL_PARSE_ERROR`.

## 4. Password scheme is replayable and weakly derived

**Severity: Medium** · `security/password.c`, `security/md5.c:295`, `tests/rigctl_parse.c:5642` · CWE-294, CWE-916

The credential a client sends is compared against `rig_make_md5(rigctld_password)`
— a **plain, unsalted MD5 of the password**, with no nonce, challenge, or session
binding. Consequences:

- The wire value is password-equivalent and constant. Anyone who observes one
  authentication can replay it indefinitely. The protocol is plaintext TCP, so
  observation requires no special position beyond the usual network vantage.
- Unsalted MD5 is trivially reversible via rainbow tables for realistic
  passwords.

Separately, `rig_password_generate_secret()` derives a "shared key" by
multiplying the password bytes together, seeding `srand()` with the product, and
taking one `rand()` value:

```c
product = pass[0];
for (i = 1; pass[i]; ++i) { product *= pass[i]; }
srand(product);
snprintf(newpass, ..., "%s\t%ld\t%ld", pass, (long)rand(), (long)time(NULL));
```

The seed space is tiny and heavily collision-prone (the product is order-
independent and wraps), and `rand()` is not a CSPRNG. The file's own comment
concedes this is "security-by-obscurity."

Worth noting for whoever fixes this: that generated key is printed and saved as
`sharedkey` (`tests/rigctld.c:319-321`) but is **not** what the verification path
compares against — `rigctld_password_check()` uses `rig_make_md5()` on the raw
password. The generated secret is effectively decorative, which is likely to
mislead operators about the strength of what is actually protecting the daemon.

The comparison loop itself is fine — it is genuinely constant-time over the
digest and correctly NUL-terminates its `padded` copy. That was the one part of
GHSA-f72v-7gmh-m9mj's weak-password finding that has been remediated
(`11dbace`); the unsalted-MD5 derivation, the `printf` of the secret at startup,
and its persistence to disk all remain as that advisory described them.

## 5. `rotctld` and `ampctld` have no authentication

**Severity: Medium (design)** · `tests/rotctl_parse.c`

`tests/rotctl_parse.c` contains no `use_password` handling whatsoever; the
mechanism exists only for `rigctld`. A reachable `rotctld` accepts rotator
positioning commands from any peer. This may be intentional, but combined with
the default all-interfaces bind it deserves an explicit decision and
documentation.

## 6. Build produces no stack-smashing protection

**Severity: Medium (hardening)** · CWE-1327

`nm -D src/.libs/libhamlib.so | grep -c stack_chk` returns **0** — there are no
`__stack_chk_fail` references anywhere in the library. Neither
`-fstack-protector*` nor `-D_FORTIFY_SOURCE` appears in the build. PIE and
`BIND_NOW` are present (inherited from distro defaults), but the two mitigations
that would most directly blunt finding 2 are absent.

This is why the 6001-byte overflow in section 2 executed to completion without
a single diagnostic. Adding `-fstack-protector-strong` and
`-D_FORTIFY_SOURCE=2` to the default `CFLAGS` is a small change with a large
payoff for a library whose entire job is parsing input from external devices.

## 7. Unbounded string building in the multicast publisher

**Severity: Low** · `src/multicast.c:145-215, 330-360` · CWE-120

The `json_add_*()` helpers take a destination pointer with no size and append
with bare `strcat`/`sprintf`:

```c
void json_add_string(char *msg, const char *key, const char *value, int addComma)
{
    strcat(msg, "\"");
    strcat(msg, key);
    ...
    strcat(msg, value);
```

`multicast_send_json()` feeds these a `char msg[8192]` and pours in two
separately-built `char buf[4096]` strings (the `ID` field, built from the model
name and port pathname, and the `ModeList`) plus per-VFO records. Nothing checks
remaining capacity at any point. I did not find an input that actually overflows
`msg` in the current tree — the realistic contributors are far short of 8 KB —
so this is reported as a latent hazard rather than an exploitable bug. The
helpers should take a buffer size and use `strncat`/`snprintf` with the
remaining space.

## 8. Defects in `rig_settings_save()`

**Severity: Low** · `src/settings.c:1093-1220`

Several problems in one function, relevant because this is the routine that
persists the `sharedkey` secret:

- `mkstemp()` is called on the **relative** template `"hamlib_settings_XXXXXX"`,
  so the temporary file lands in the process's current working directory rather
  than a controlled location. `mkstemp` does create it `0600`, so the contents
  are not exposed, but the location is not the caller's choice.
- The two parse-failure paths (`s == NULL`, `v == NULL`) `return -RIG_EINTERNAL`
  without `remove()`ing the temp file, leaving a copy of the settings — secret
  included — behind in the CWD.
- `char *tmp = strdup(buf);` is never freed on any path, including the normal
  loop iteration: a leak on every line of the settings file.
- `fprintf(fptmp, vformat, s, value)` passes the `void *value` pointer for every
  type, but the formats are typed (`"%s=%d\n"` for `e_INT`, etc.). Printing a
  pointer through `%d` is undefined behavior. The `e_LONG` format `"%s=%l\n"`
  uses `%l`, which is not a valid conversion specification at all.
- The success path returns `-RIG_ENIMPL`, and the `if (fp == NULL)` block at
  line 1136 is unreachable — the function already returned for that condition at
  line 1112. Inside that dead block, `fopen(..., "w")` is used without a NULL
  check.

None of these are attacker-controlled formats, so this is a correctness and
hygiene issue rather than a format-string vulnerability.

## 9. Notes on things that looked risky but check out

Recorded so the next reviewer does not re-derive them:

- `rigctld_password_check()` (`tests/rigctl_parse.c:5634`) bounds its
  `strncpy` to `HAMLIB_SECRET_LENGTH` and explicitly terminates `padded`; the
  `i <= len` loop stays in bounds for both buffers.
- `set_password` (`tests/rigctl_parse.c:5708`) contains a real bug —
  `strncpy(rigctld_password, passwd, sizeof(passwd) - 1)` uses `sizeof` on a
  pointer — but the whole function is inside `#if 0` and its table entry is
  commented out, so it is not reachable.
- `rotctl_parse.c:2684`'s unbounded `sscanf(arg1, "%s", &loc)` is safe in
  practice: `arg1` is filled by a `%127s` conversion and `loc` is
  `MAXARGSZ + 1 == 128` bytes.
- `rigs/dummy/gqrx.c:668` uses an unbounded `%s`, but source and destination are
  both `MAXARGLEN`, so a maximal token exactly fits.
- `rotators/cnctrk/cnctrk.c:48` passes a string to `system()`, but the only
  interpolated values are `%6.2f` doubles — no injection path.
- `src/settings.c:527` also calls `system()`, on `tuner_control_pathname`. The
  path must first pass `access(..., X_OK)`, which constrains it to naming a real
  executable, and the setting is operator-controlled configuration.

---

## Suggested order of work

1. Drop the `arg1 != NULL` clause from the authentication gate (finding 1) —
   one-line change, closes an unauthenticated remote DoS.
2. Bound the `%s` conversions in `smartsdr_parse_S()` (finding 2).
3. Return an error on `fscanf` failure in the `\command` path (finding 3).
4. Add `-fstack-protector-strong` and `-D_FORTIFY_SOURCE=2` to the default build
   (finding 6) — cheap defense-in-depth for the whole rig-driver corpus, which
   is full of similar fixed-size parsing.
5. Replace the MD5 password exchange with a challenge–response or, preferably,
   defer transport security to TLS/SSH tunneling and document that (finding 4).

## Reproduction notes

Built with `./bootstrap && ./configure --disable-shared --enable-static
--with-included-ltdl && make`. Findings 1 and 3 were reproduced against
`tests/rigctld` (the latter under Valgrind); finding 2 against `tests/rigctl`
pointed at a stub TCP server, and independently under AddressSanitizer.
