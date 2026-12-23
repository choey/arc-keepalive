#!/usr/bin/env python3
"""patch.py — keep Arc working as a browser past its 2026-12-22 kill switch.

A ONE-SHOT, local, reversible patch to your own installed copy of a free app.
Nothing runs in the background: no daemon, no server, no login item. It finds
your installed Arc, asks for confirmation, edits it once, re-signs it, and Arc
launches normally forever after. `revert` puts the untouched original back.
See README.md for the full write-up.

Usage:
    ./patch.py [install|patch|flags|session|verify|revert] [-y]   (default: install)

    install/patch look for a patchable Arc (in /Applications and ~/Applications,
    or ARC_APP) and confirm before touching it; pass -y to skip the prompt.

Env overrides:
    ARC_APP     path to Arc.app   (default: autodetect /Applications, ~/Applications)
    ARC_BACKUP  backup location    (default ~/Arc-original-backup-20261222)

Requires: Apple Silicon, macOS command-line tools (codesign, lipo, ditto),
and Python 3.
"""

import bisect
import contextlib
import glob
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

HOME = Path.home()
SUPPORT = HOME / "Library/Application Support/Arc"
BACKUP = Path(os.environ.get("ARC_BACKUP", HOME / "Arc-original-backup-20261222"))
BUNDLE_ID = "company.thebrowser.Browser"

# Where Arc lives; autodetected by find_patchable_arc(), overridable with ARC_APP.
# Resolved for real in preflight(); these defaults cover read-only commands.
APP = Path(os.environ.get("ARC_APP", "/Applications/Arc.app"))
BIN = APP / "Contents/MacOS/Arc"


class PatchError(Exception):
    """Arc could not be located or patched (e.g. not installed, or not patchable)."""

# userStatus(client:) -> return .valid (enum raw value 0): mov w0, #0 ; ret
PATCH_BYTES = bytes.fromhex("00008052c0035fd6")

# Verified build 93916 (Arc 1.178.2), arm64 slice — fast path and tripwire.
KNOWN_SHA256 = "7e0248258a5ce57594340f40797fa0592bf89b6b6e2c5512cba8376ed47ec453"
KNOWN_VA = 0x102F9E5EC
KNOWN_PROLOGUE = bytes.fromhex("ffc306d1fa6716a9")  # sub sp,#0x1b0 ; stp x26,x25,[sp,#0x160]

# The flags that drive the shutdown UI; an override source beats the remote value.
SHUTDOWN_FLAGS = (
    "arc-force-sign-out-enabled=false"
    "|arc-farewell-banner-enabled=false"
    "|arc-updates-dialog-enabled=false"
)

# Minimal entitlements only. Restricted entitlements (iCloud, web-browser
# public-key-credential, keychain-access-groups) require a provisioning profile;
# ad-hoc signing them with none makes AMFI kill the process at spawn (crash:
# CODESIGNING "Invalid Page"). Keep just what the hardened runtime needs.
ENTITLEMENTS = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>com.apple.security.cs.disable-library-validation</key><true/>
  <key>com.apple.security.cs.allow-dyld-environment-variables</key><true/>
</dict></plist>"""

# Date.timeIntervalSinceReferenceDate epoch: 2001-01-01 in unix seconds.
REFERENCE_DATE_EPOCH = 978_307_200.0


def say(message):
    """Print a bold status line."""
    print(f"\033[1m{message}\033[0m")


def run(*args):
    """Run a command, raising on failure."""
    subprocess.run(list(args), check=True)


def run_quiet(*args):
    """Run a command, swallowing output and exit status; return the exit code."""
    return subprocess.run(args, check=False, capture_output=True).returncode


def arc_running():
    return run_quiet("pgrep", "-f", f"^{BIN}") == 0


def thin_arm64(src, dst):
    """Extract the arm64 slice of a Mach-O, or copy it if already thin."""
    if run_quiet("lipo", "-thin", "arm64", str(src), "-output", str(dst)) != 0:
        shutil.copy(src, dst)


# --------------------------------------------------------------------------- #
#  Mach-O: locate userStatus(client:) by the "fake ID" log string it contains  #
# --------------------------------------------------------------------------- #
def _sign_extend(value, bits):
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def _parse_macho(data):
    """Return (segments, func_starts, text_vmaddr, __text section, __cstring section)."""
    if struct.unpack_from("<I", data, 0)[0] not in (0xFEEDFACF, 0xCFFAEDFE):
        raise PatchError("not a thin arm64 Mach-O (lipo -thin arm64 first)")

    segments = []            # (vmaddr, fileoff, filesize)
    func_starts = None       # (offset, size) of LC_FUNCTION_STARTS payload
    text_vmaddr = None       # __TEXT segment base = image base
    text_sect = None         # (addr, fileoff, size) of __text
    cstring_sect = None      # (addr, fileoff, size) of __cstring

    ncmds = struct.unpack_from("<I", data, 16)[0]
    pos = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmd == 0x19:  # LC_SEGMENT_64
            name = data[pos + 8:pos + 24].split(b"\0")[0]
            vmaddr, _vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, pos + 24)
            segments.append((vmaddr, fileoff, filesize))
            if name == b"__TEXT":
                text_vmaddr = vmaddr
            nsects = struct.unpack_from("<I", data, pos + 64)[0]
            sect = pos + 72
            for _s in range(nsects):
                sname = data[sect:sect + 16].split(b"\0")[0]
                addr, size = struct.unpack_from("<QQ", data, sect + 32)
                offset = struct.unpack_from("<I", data, sect + 48)[0]
                if sname == b"__text":
                    text_sect = (addr, offset, size)
                elif sname == b"__cstring":
                    cstring_sect = (addr, offset, size)
                sect += 80
        elif cmd == 0x26:  # LC_FUNCTION_STARTS
            func_starts = struct.unpack_from("<II", data, pos + 8)
        pos += cmdsize

    return segments, func_starts, text_vmaddr, text_sect, cstring_sect


def _string_vmaddr(data, cstring_sect, needle):
    """Virtual address of the C-string in __cstring that contains `needle`."""
    found = data.find(needle)
    if found < 0:
        raise PatchError("anchor string not found (unexpected Arc build)")
    start = data.rfind(b"\0", 0, found) + 1
    addr, fileoff, _size = cstring_sect
    return addr + (start - fileoff)


def _xrefs_to(data, text_sect, target_va):
    """File addresses of every ADRP+ADD pair in __text that computes `target_va`."""
    base, fileoff, size = text_sect
    words = struct.unpack_from(f"<{size // 4}I", data, fileoff)
    hits = set()
    for i, word in enumerate(words):
        if (word & 0x9F000000) != 0x90000000:  # not ADRP
            continue
        reg = word & 0x1F
        imm = _sign_extend((((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 3), 21) << 12
        page = ((base + i * 4) & ~0xFFF) + imm
        for j in range(i + 1, min(i + 9, len(words))):
            follow = words[j]
            is_add = (follow & 0x7F800000) == 0x11000000
            if is_add and ((follow >> 5) & 0x1F) == reg:
                add_imm = (follow >> 10) & 0xFFF
                if (follow >> 22) & 1:
                    add_imm <<= 12
                if page + add_imm == target_va:
                    hits.add(base + j * 4)
    return hits


def _function_starts(data, func_starts, image_base):
    """Decode LC_FUNCTION_STARTS (ULEB128 deltas) into sorted entry VAs."""
    offset, size = func_starts
    pos, end = offset, offset + size
    addr = image_base
    starts = []
    first = True
    while pos < end:
        shift = 0
        delta = 0
        while True:
            byte = data[pos]
            pos += 1
            delta |= (byte & 0x7F) << shift
            if not byte & 0x80:
                break
            shift += 7
        if delta == 0 and not first:
            break
        addr += delta
        starts.append(addr)
        first = False
    starts.sort()
    return starts


def locate_userstatus(data):
    """Return (file_offset, entry_va) of userStatus(client:) in a thin arm64 slice."""
    segments, func_starts, image_base, text_sect, cstring_sect = _parse_macho(data)

    anchor_va = _string_vmaddr(data, cstring_sect, b"because of fake ID")
    xrefs = _xrefs_to(data, text_sect, anchor_va)
    if not xrefs:
        raise PatchError("no code reference to the anchor string")

    starts = _function_starts(data, func_starts, image_base)
    enclosing = {starts[bisect.bisect_right(starts, x) - 1] for x in xrefs}
    if len(enclosing) != 1:
        raise PatchError(f"ambiguous enclosing function: {[hex(x) for x in enclosing]}")
    entry_va = enclosing.pop()

    for vmaddr, fileoff, filesize in segments:
        if filesize and vmaddr <= entry_va < vmaddr + filesize:
            return fileoff + (entry_va - vmaddr), entry_va
    raise PatchError("located function is outside any mapped segment")


# --------------------------------------------------------------------------- #
#  Discovery and confirmation                                                   #
# --------------------------------------------------------------------------- #
def _candidate_apps():
    env = os.environ.get("ARC_APP")
    paths = [Path(env)] if env else []
    paths += [Path("/Applications/Arc.app"), HOME / "Applications/Arc.app"]
    seen = set()
    for path in paths:
        if path not in seen:
            seen.add(path)
            yield path


def _arc_version(app):
    plist = app / "Contents/Info.plist"

    def read(key):
        result = subprocess.run(
            ["defaults", "read", str(plist), key],
            check=False, capture_output=True, text=True,
        )
        return result.stdout.strip() if result.returncode == 0 else "?"

    return read("CFBundleShortVersionString"), read("CFBundleVersion")


def find_patchable_arc():
    """Return (app_path, already_patched) for the first installed Arc we can patch."""
    say("Searching for a patchable Arc…")
    for app in _candidate_apps():
        binary = app / "Contents/MacOS/Arc"
        if not binary.exists():
            continue
        say(f"  checking {app}…")
        slice_path = _tempfile()
        try:
            thin_arm64(binary, slice_path)
            data = Path(slice_path).read_bytes()
            offset, _entry_va = locate_userstatus(data)
        except PatchError:
            continue
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(slice_path)
        return app, data[offset:offset + len(PATCH_BYTES)] == PATCH_BYTES
    raise PatchError("No patchable Arc installation found in /Applications or ~/Applications.")


def confirm(prompt, assume_yes):
    if assume_yes:
        return True
    try:
        return input(f"{prompt} [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def preflight(assume_yes):
    """Locate a patchable Arc, point the script at it, and confirm before changing it."""
    global APP, BIN
    app, already = find_patchable_arc()
    APP = app
    BIN = app / "Contents/MacOS/Arc"
    version, build = _arc_version(app)
    suffix = " — already patched" if already else ""
    say(f"Found Arc {version} (build {build}) at {app}{suffix}.")
    if not confirm("Patch this installation?", assume_yes):
        raise SystemExit("Aborted; nothing changed.")


# --------------------------------------------------------------------------- #
#  Actions                                                                      #
# --------------------------------------------------------------------------- #
def quit_arc():
    run_quiet("osascript", "-e", f'tell application id "{BUNDLE_ID}" to quit')
    for _ in range(10):
        if not arc_running():
            return
        time.sleep(1)
    run_quiet("pkill", "-TERM", "-f", f"^{BIN}")
    time.sleep(2)


def backup():
    if BACKUP.is_dir():
        say(f"Backup already at {BACKUP} (keeping it)")
    else:
        say(f"Backing up {APP} -> {BACKUP}")
        run("cp", "-R", str(APP), str(BACKUP))


def patch_bin():
    # Build the patched bundle FRESH in a staging dir (all new inodes), then swap
    # it into place. Overwriting in place reuses inodes whose Developer-ID code
    # signature the kernel cached while Arc ran, so it validates new bytes against
    # stale hashes and dies with CODESIGNING "Invalid Page". A fresh bundle has no
    # cached cs records and launches cleanly.
    stage = APP.parent / ".Arc-patched-stage.app"
    previous = APP.parent / ".Arc-prev.app"
    _rmtree(stage)
    _rmtree(previous)

    say("Staging a fresh patched bundle...")
    run("ditto", str(BACKUP), str(stage))
    staged_bin = stage / "Contents/MacOS/Arc"

    slice_path = _tempfile()
    thin_arm64(staged_bin, slice_path)
    data = Path(slice_path).read_bytes()
    os.unlink(slice_path)
    digest = hashlib.sha256(data).hexdigest()

    offset, entry_va = locate_userstatus(data)
    if digest == KNOWN_SHA256:
        say(f"Build 93916 (1.178.2) recognised; userStatus at {entry_va:#x}.")
        if entry_va != KNOWN_VA:
            raise SystemExit(f"known build but locator gave {entry_va:#x} != {KNOWN_VA:#x}")
        if data[offset:offset + len(KNOWN_PROLOGUE)] != KNOWN_PROLOGUE:
            raise SystemExit("known-build prologue mismatch")
    else:
        say(f"Unrecognised build (sha {digest[:12]}…); located userStatus at {entry_va:#x}.")

    patched = bytearray(data)
    if bytes(patched[offset:offset + len(PATCH_BYTES)]) == PATCH_BYTES:
        print(f"already patched @{offset:#x}")
    else:
        patched[offset:offset + len(PATCH_BYTES)] = PATCH_BYTES
        print(f"patched @{offset:#x}")

    staged_bin.write_bytes(bytes(patched))  # thin arm64 replaces the staged universal binary
    staged_bin.chmod(0o755)

    _rmtree(stage / "Contents/_CodeSignature")
    with contextlib.suppress(FileNotFoundError):
        os.unlink(stage / "Contents/embedded.provisionprofile")
    run("xattr", "-cr", str(stage))

    ent_path = _tempfile(suffix=".plist")
    Path(ent_path).write_text(ENTITLEMENTS)
    run("codesign", "-f", "-s", "-", "-o", "runtime", "--entitlements", ent_path, str(stage))
    run("codesign", "--verify", str(stage))
    os.unlink(ent_path)

    os.rename(APP, previous)
    os.rename(stage, APP)
    _rmtree(previous)
    say("Patched bundle swapped into place.")

    lsregister = Path(
        "/System/Library/Frameworks/CoreServices.framework/Frameworks/"
        "LaunchServices.framework/Support/lsregister"
    )
    if lsregister.exists():
        run_quiet(str(lsregister), "-f", str(APP))


def flags():
    # override source beats the remote LaunchDarkly value; persists in user defaults
    run("defaults", "write", BUNDLE_ID, "transientFeatureFlagOverrides", "-string", SHUTDOWN_FLAGS)
    run_quiet("defaults", "delete", BUNDLE_ID, "arcFarewellBannerDismissedStage")
    say("Shutdown feature flags overridden off.")


def session():
    current = SUPPORT / "StorableAuthState.json"
    newest = _newest_saved_session()

    if current.exists() and current.stat().st_size > 40:
        say("Current session already looks populated; leaving it.")
        return

    preserved = current.with_name(current.name + ".pre-restore")
    if current.exists() and not preserved.exists():
        shutil.copy(current, preserved)

    if newest:
        shutil.copy(newest, current)
        say(f"Restored session from {newest.name}.")
    else:
        current.write_text(json.dumps(_stub_session()))
        say("No surviving session; wrote a local stub so Arc opens straight to the browser.")


def _newest_saved_session():
    """Most recent StorableAuthState.*.json that actually holds a signed-in user."""
    candidates = sorted(
        glob.glob(str(SUPPORT / "StorableAuthState.*.json")),
        key=os.path.getmtime,
        reverse=True,
    )
    for path in candidates:
        try:
            state = json.loads(Path(path).read_text())
        except (OSError, ValueError):
            continue
        if state.get("session", {}).get("user", {}).get("id"):
            return Path(path)
    return None


def _stub_session():
    # Shape must match BaseModels.AuthSession/User Codable exactly or the whole
    # session decodes to nil and Arc shows the sign-in page:
    #   - avatarUrl is a non-optional URL; "" fails URL decoding -> give a real URL
    #   - createdAt is a Date = secondsSinceReferenceDate (2001-01-01), not unix epoch
    created_at = time.time() - REFERENCE_DATE_EPOCH - 86400 * 400
    return {
        "version": 1,
        "session": {
            "user": {
                "id": str(uuid.uuid4()),
                "name": "Arc User",
                "email": "user@arc.local",
                "avatarUrl": "https://arc.net/favicon.ico",
                "createdAt": created_at,
            },
            "finishedOnboarding": True,
            "wasExistingUser": True,
        },
    }


def verify():
    slice_path = _tempfile()
    thin_arm64(BIN, slice_path)
    data = Path(slice_path).read_bytes()
    os.unlink(slice_path)

    offset, _entry_va = locate_userstatus(data)
    patched = data[offset:offset + len(PATCH_BYTES)] == PATCH_BYTES
    print(f"userStatus patch present: {patched} (@{offset:#x})")

    signed = run_quiet("codesign", "--verify", str(APP)) == 0
    print("signature OK" if signed else "signature INVALID")

    result = subprocess.run(
        ["defaults", "read", BUNDLE_ID, "transientFeatureFlagOverrides"],
        check=False, capture_output=True, text=True,
    )
    print(result.stdout.strip() if result.returncode == 0 else "(no flag override set)")
    return 0 if patched else 1


def _finish(code):
    """Print a closing note pointing at the backup, then pass the exit code on."""
    if code == 0:
        say(f"Done. Your original Arc is backed up at {BACKUP}.")
        say("Run ./patch.py revert to restore it.")
    return code


def revert():
    if not BACKUP.is_dir():
        raise SystemExit(f"No backup at {BACKUP}")
    quit_arc()
    _rmtree(APP)
    run("cp", "-R", str(BACKUP), str(APP))
    run_quiet("defaults", "delete", BUNDLE_ID, "transientFeatureFlagOverrides")
    say("Reverted Arc to the original backup and removed flag overrides.")


# --------------------------------------------------------------------------- #
#  Small filesystem helpers                                                     #
# --------------------------------------------------------------------------- #
def _rmtree(path):
    shutil.rmtree(path, ignore_errors=True)


def _tempfile(suffix=""):
    fd, path = tempfile.mkstemp(suffix=suffix)
    os.close(fd)
    return path


def main():
    args = sys.argv[1:]
    assume_yes = False
    for flag in ("-y", "--yes"):
        if flag in args:
            assume_yes = True
            args.remove(flag)
    command = args[0] if args else "install"

    try:
        if command == "install":
            preflight(assume_yes)
            backup()
            quit_arc()
            patch_bin()
            flags()
            session()
            sys.exit(_finish(verify()))
        elif command == "patch":
            preflight(assume_yes)
            backup()
            quit_arc()
            patch_bin()
            sys.exit(_finish(verify()))
        elif command == "flags":
            flags()
        elif command == "session":
            session()
        elif command == "verify":
            sys.exit(verify())
        elif command == "revert":
            revert()
        else:
            print("usage: patch.py {install|patch|flags|session|verify|revert} [-y]")
            sys.exit(2)
    except PatchError as err:
        raise SystemExit(f"error: {err}") from err


if __name__ == "__main__":
    main()
