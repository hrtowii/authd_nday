# authd: any local user gains root via a password-less admin authorization

## Affected
- **PATCHED IN 27.2**
- **macOS 26.5.1 (25F80, Security.framework 61901.120.67)
- Component: `authd` (`/usr/libexec/authd`) — the Authorization Services rules engine; reachable by any local process that can call the public `Authorization*` API (SSH sessions qualify; no GUI needed)

## Mechanism

**1. Anyone can add a rule whose only check is the skippable one.** The `config.add.` meta-right is class ALLOW ("Anyone is allowed to add any (non-wildcard) rights", `authorization.plist:634-639`) 

```
R1 = { class: user, group: admin, shared: true, mechanisms: ["builtin:authenticate"] }
```

`builtin:authenticate` is authd's own password check. Shipped rights that use it always continue the mechanism list with a `...,privileged` entry that re-verifies in authhost — that fallback is why shipped rules stay safe. A rule with `builtin:authenticate` as the *only* mechanism can only be created through the add path, which hands it out for free.

**2. "Credentials provided" is set by the client, before any password check, and never revoked on failure.** In `_parse_environment` (engine.m):

```objc
1338:  if (user && pass) engine->credentialsProvided = true;     /* password STRING present — not verified */
...
1347:  if (!(engine->flags & kAuthorizationFlagSkipInternalAuth)) {
1349:      require_action(checkpw_internal(pw, pass) == CHECKPW_SUCCESS, done, ...)   /* runs, FAILS, exits block */
       }                                                            /* credentialsProvided is still true */
```

The evaluation loop then skips plain `builtin:authenticate` whenever `credentialsProvided` is set (engine.m:610), and the loop result was initialized to ALLOW (engine.m:530). Four independent triggers set the flag: the public `kAuthorizationFlagSkipInternalAuth` flag; presence of `ap-pam-service-name` in the env (any value, including empty); the sheet flag, whose strip for non-Apple-signed creators writes the wrong variable and is a no-op in release (engine.m:1588-1597); and — discovered at runtime — **no trigger at all**: the plain wrong-password path above leaves the flag set after `checkpw` fails.

**3. A valid credential is fabricated for a client-named user, with no password check.** `_evaluate_authentication` mints `credential_create(<uid of the username the client supplied>)` (engine.m:832) — valid for any existing account (`credential.c:119-156`); the subsequent check inspects group/timeout/session-owner only, never a password.

**The grant.** One `AuthorizationCopyRights` call requests `[R1, system.privilege.admin]` with any username/password strings: R1's only mechanism is skipped → result stays Allow → credential fabricated for the named admin → the same call's evaluation of `system.privilege.admin` sweeps the engine's credentials, finds the (non-shared clone of the) admin credential, passes the group check → **granted**. Credentials persist on the auth token and (shared clone) in the per-session store (engine.m:1926-1928, session.c:173-181).

## Runtime evidence 
The PoC runs as uid 503 (`pocnada`, created by the harness, random password). The password supplied to authd is the literal string `definitely-wrong-password`. There is no prompt and no GUI.

```
RightSet: com.evil.poc.r1 = {class:user, group:admin, shared:true, mechanisms:[builtin:authenticate]}
RightSet result: 0 (errAuthorizationSuccess)
CopyRights: rights=[com.evil.poc.r1, system.privilege.admin] user=ibarahime flags=0x00000212 (SkipInternalAuth=set)
CopyRights result: 0 (errAuthorizationSuccess)
tool output: uid=503(pocnada) gid=20(staff) euid=0(root) groups=...
```

authd's own log states the identity confusion:

```
authd: UID 503 authenticated as user ibarahime (UID 501) for right 'com.evil.poc.r1'
```


## Impact

Any local user obtains `system.privilege.admin` **without knowing any password**, and from there root code execution via the `AuthorizationExecuteWithPrivileges` trampoline. 
