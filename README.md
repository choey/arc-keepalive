# arc-keepalive

Keep [Arc](https://arc.net) working as a **browser** past The Browser Company's
2026‑12‑22 shutdown, instead of a billboard for their new product.

This is a **one‑shot, local, reversible patch** to your own installed copy of a
free app. Nothing runs in the background — no daemon, no server, no login item.
It edits `/Applications/Arc.app` once, re‑signs it, and Arc launches normally
forever after. `revert` puts the untouched original back.

---

## TL;DR — patch it in one step

```bash
./patch.py
```

`install` is the default, so bare `./patch.py` runs it (same as `./patch.py
install`). It finds your installed Arc (in `/Applications` or `~/Applications`),
prints the version it found, and asks you to confirm before changing anything.
If no patchable Arc is found it errors out and touches nothing. Add `-y` to skip
the prompt.

Then open Arc. On the **first** launch macOS will ask to let Arc use a few
keychain items (because the app is now re‑signed) — click **Always Allow**. Arc
opens straight into your spaces and tabs. Done.

To undo everything:

```bash
./patch.py revert
```

---

## What the kill switch does

Arc 1.178.2 (build 93916) ships a remote kill switch. On/after 2026‑12‑22 it:

1. **Force‑signs you out** — LaunchDarkly flag `arc-force-sign-out-enabled`.
2. **Shows a farewell banner** — `arc-farewell-banner-enabled`.
3. **Shows a "sunsetting" dialog** — `arc-updates-dialog-enabled`.
4. With no session, `AuthFeature` renders the **"Thank you for using Arc / Arc
   is no longer available"** wall (`ThankYouView`) instead of the browser.
5. Even if you restore a session, `userStatus(client:)` **re‑wipes it**
   (`"Cleaning up session because of fake ID"`) because the now‑dead backend
   can't validate your account against Firebase.

The flags are cached locally in `~/Library/Preferences/com.launchdarkly.client.*`
and can be overridden; `userStatus` is the hard gate and lives in the binary.

## What the patch does

Three independent moves, all local:

| # | Target | Fix |
|---|--------|-----|
| 1 | `userStatus(client:)` in the arm64 binary | Overwrite the function entry with `mov w0,#0 ; ret` so it always returns `.valid` (enum raw value `0`). Defeats #4 and #5 — the session is never wiped and the farewell wall never shows. |
| 2 | `transientFeatureFlagOverrides` user‑default | Set `arc-force-sign-out-enabled=false｜arc-farewell-banner-enabled=false｜arc-updates-dialog-enabled=false`. An override source beats the remote value, killing #1/#2/#3. |
| 3 | `StorableAuthState.json` | Write a well‑formed local session so Arc opens straight to the browser (see **Sessions** below). |

After editing the binary the app is re‑signed **ad‑hoc** (Apple's `codesign -s -`)
so macOS will still run it.

### Why a fresh bundle, not an in‑place edit

Overwriting `Arc` while its path's inodes still carry the kernel's cached
Developer‑ID code‑signature makes it validate the new bytes against stale hashes
and die at launch with `EXC_BAD_ACCESS` / `CODESIGNING "Invalid Page"`. So the
script builds the patched bundle in a **staging dir** (`ditto` = all new inodes),
signs it there, and swaps it into place.

### Why only two entitlements

The re‑sign uses just `cs.disable-library-validation` and
`cs.allow-dyld-environment-variables`. **Restricted** entitlements (iCloud,
`web-browser.public-key-credential`, `keychain-access-groups`) require a
provisioning profile; ad‑hoc‑signing them with none makes **AMFI kill the
process at spawn** — the same `CODESIGNING "Invalid Page"` crash. The tradeoff:
**passkeys/WebAuthn and iCloud sync stop working.** Normal browsing, tabs,
saved passwords and your local spaces are unaffected.

### Sessions

Your spaces, tabs and folders live in **plaintext** `StorableSidebar.json` and
are **not** keyed to your account id, so they load with any valid session. The
script restores your newest real saved session if one survived the force‑sign‑out;
otherwise it writes a minimal stub. The stub must match Arc's `Codable` shape
exactly or it silently decodes to `nil` and you land back on the sign‑in page:

```jsonc
{"version":1,"session":{
  "user":{
    "id":"<uuid>","name":"Arc User","email":"user@arc.local",
    "avatarUrl":"https://arc.net/favicon.ico",   // non-optional URL — "" fails to decode
    "createdAt": <secondsSinceReferenceDate>      // Date since 2001-01-01, NOT unix epoch
  },
  "finishedOnboarding":true,"wasExistingUser":true}}
```

---

## Minor‑version compatibility

The feature‑flag override (#2) and the session (#3) are version‑independent —
they key off names and a `Codable` shape that are stable across minor releases.

Only the **binary patch** (#1) moves, because `userStatus`'s address changes
every build. The script does **not** hard‑code the address. It finds the
function on whatever build you have:

1. Locate the log string **`"…because of fake ID"`** in `__cstring`.
2. Scan `__text` for the `ADRP`+`ADD` pair that loads that string's address.
3. Walk back to the **enclosing function** via `LC_FUNCTION_STARTS`. That
   function *is* `userStatus(client:)`.
4. Overwrite its entry with `mov w0,#0 ; ret`.

Because step 4 replaces the whole prologue with an immediate return, it doesn't
matter what the original instructions were — any build whose `userStatus` still
returns a status enum (`.valid == 0`) is patched correctly.

For the one **verified** build (93916 / 1.178.2) the script also checks the
arm64 slice SHA‑256 and asserts the located address and original prologue bytes
match exactly — a tripwire against a bad locate. On any other build it prints
the address it found and patches there.

**If a future build renames the anchor string or changes the enum**, the locator
will either fail loudly (string gone → `anchor string not found`) or the patch
will land but need re‑checking. Update `KNOWN_SHA` / `KNOWN_VA` / `KNOWN_OLD` at
the top of the script to pin and verify a new build.

---

## Commands

```bash
./patch.py install   # find Arc + confirm, then backup + patch + flags + session + verify
./patch.py patch     # find Arc + confirm, then just the binary patch (+ backup, verify)
./patch.py flags     # just the feature-flag overrides
./patch.py session   # just the local session
./patch.py verify    # check: patch present? signature valid? flags set?
./patch.py revert    # restore the original app from backup, clear overrides
```

`install` and `patch` autodetect Arc and prompt for confirmation; pass `-y` to
skip the prompt. Environment overrides: `ARC_APP` (default: autodetect
`/Applications` then `~/Applications`), `ARC_BACKUP`
(default `~/Arc-original-backup-20261222`).

## Safety & reversibility

- The untouched original is copied to `~/Arc-original-backup-20261222` before
  anything changes; `revert` restores it byte‑for‑byte.
- Everything is local to your machine. No network calls, no data leaves.
- A macOS update that re‑quarantines the app → just run `./patch.py install`
  again (idempotent).
- Requirements: Apple Silicon, macOS with the Xcode command‑line tools
  (`codesign`, `lipo`, `ditto`) and Python 3.

## Caveats

- **Passkeys/WebAuthn and iCloud sync** don't work under ad‑hoc signing.
- First launch shows **keychain prompts** — click *Always Allow* once; the
  ad‑hoc signature is stable so it sticks (don't re‑sign unnecessarily).
- Anything that needs Arc's **dead backend** (new sign‑ups, cross‑device sync,
  shared links) is gone for good — this keeps the *browser* working, not the
  service.
