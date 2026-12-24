#!/usr/bin/env python3
"""Inject a tweak dylib into an .ipa and ad-hoc sign it.

The tweak dylib is added with an LC_LOAD_DYLIB load command placed in the
existing header padding, so no offsets shift. Works for the arm64 Mach-O
binaries in SideStore / LiveContainer IPAs.
"""

import argparse
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zipfile

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
LC_LOAD_DYLIB = 0x0C
LC_SEGMENT_64 = 0x19
HEADER_SIZE = 32


def align8(value):
    return (value + 7) & ~7


def build_load_command(load_path):
    raw = load_path.encode() + b"\0"
    cmdsize = align8(24 + len(raw))
    return struct.pack("<IIIIII", LC_LOAD_DYLIB, cmdsize, 24, 2, 0x10000, 0x10000) + raw + b"\0" * (cmdsize - 24 - len(raw))


def mach_header(data):
    if len(data) < HEADER_SIZE:
        raise SystemExit("binary too small for a Mach-O header")
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from("<IiiIIIII", data, 0)
    if magic != MH_MAGIC_64:
        raise SystemExit("not a 64-bit Mach-O (magic %#x)" % magic)
    if cputype != CPU_TYPE_ARM64:
        raise SystemExit("unexpected cputype %#x (only arm64 supported)" % cputype)
    return ncmds, sizeofcmds


def dylib_paths(data):
    ncmds, sizeofcmds = mach_header(data)
    offset = HEADER_SIZE
    names = []
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, offset)
        if size < 8:
            raise SystemExit("corrupt load command")
        if cmd == LC_LOAD_DYLIB:
            name_offset = struct.unpack_from("<I", data, offset + 8)[0]
            end = data.index(b"\0", offset + name_offset)
            names.append(data[offset + name_offset:end].decode("utf-8", "replace"))
        offset += size
    return names


def inject_load_command(data, load_path):
    ncmds, sizeofcmds = mach_header(data)
    if load_path in dylib_paths(data):
        return data, False
    command = build_load_command(load_path)
    offset = HEADER_SIZE
    first_data = len(data)
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, offset)
        if cmd == LC_SEGMENT_64:
            nsects = struct.unpack_from("<I", data, offset + 64)[0]
            section = offset + 72
            for _ in range(nsects):
                section_offset = struct.unpack_from("<I", data, section + 48)[0]
                if section_offset:
                    first_data = min(first_data, section_offset)
                section += 80
        offset += size
    end = HEADER_SIZE + sizeofcmds
    slack = first_data - end
    if slack < len(command):
        raise SystemExit("not enough header padding: need %d bytes, have %d" % (len(command), slack))
    if any(data[end:end + len(command)]):
        raise SystemExit("header padding is not empty")
    patched = bytearray(data)
    patched[end:end + len(command)] = command
    struct.pack_into("<I", patched, 16, ncmds + 1)
    struct.pack_into("<I", patched, 20, sizeofcmds + len(command))
    return bytes(patched), True


def extract_ipa(ipa, destination):
    with zipfile.ZipFile(ipa) as archive:
        for info in archive.infolist():
            name = info.filename
            if not name or name.startswith("/") or ".." in name.split("/"):
                raise SystemExit("unsafe zip entry: %r" % name)
            mode = info.external_attr >> 16
            target = os.path.join(destination, name)
            if info.is_dir():
                os.makedirs(target, exist_ok=True)
                if mode:
                    os.chmod(target, mode & 0o7777)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            if stat.S_ISLNK(mode):
                os.symlink(archive.read(info).decode(), target)
            else:
                with open(target, "wb") as handle:
                    handle.write(archive.read(info))
                os.chmod(target, (mode & 0o7777) or 0o644)


def pack_ipa(root, output):
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for directory, dirs, files in os.walk(root):
            dirs.sort()
            files.sort()
            relative_dir = os.path.relpath(directory, root)
            if relative_dir != ".":
                st = os.lstat(directory)
                info = zipfile.ZipInfo(relative_dir + "/")
                info.external_attr = ((st.st_mode & 0xFFFF) << 16) | 0x10
                archive.writestr(info, b"")
            for name in files:
                path = os.path.join(directory, name)
                relative = os.path.relpath(path, root)
                st = os.lstat(path)
                info = zipfile.ZipInfo(relative, date_time=time.localtime(st.st_mtime)[:6])
                info.external_attr = (st.st_mode & 0xFFFF) << 16
                if stat.S_ISLNK(st.st_mode):
                    archive.writestr(info, os.readlink(path), zipfile.ZIP_STORED)
                else:
                    with open(path, "rb") as handle:
                        archive.writestr(info, handle.read(), zipfile.ZIP_DEFLATED)


def run(command):
    print("+", " ".join(command), flush=True)
    subprocess.run(command, check=True)


def command_inject(args):
    work = tempfile.mkdtemp(prefix="sra-ipa-")
    try:
        extract_ipa(args.input, work)
        binary = os.path.join(work, args.binary)
        if not os.path.isfile(binary):
            raise SystemExit("binary not found in ipa: %s" % args.binary)
        with open(binary, "rb") as handle:
            data = handle.read()
        patched, changed = inject_load_command(data, args.load_path)
        if changed:
            with open(binary, "wb") as handle:
                handle.write(patched)
        destination = os.path.join(work, args.dylib_destination)
        os.makedirs(os.path.dirname(destination), exist_ok=True)
        shutil.copyfile(args.dylib, destination)
        os.chmod(destination, 0o755)
        if args.ldid:
            run([args.ldid, "-S", destination])
            if changed:
                run([args.ldid, "-S", binary])
        elif args.codesign:
            run([args.codesign, "--force", "--sign", "-", destination])
            if changed:
                run([args.codesign, "--force", "--sign", "-", binary])
        names = dylib_paths(patched if changed else data)
        if args.load_path not in names:
            raise SystemExit("verification failed: load command missing")
        print("injected %s -> %s (new=%s), load commands now: %s" % (args.dylib, args.binary, changed, [n for n in names if "SRAAutoRenew" in n]))
        os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
        pack_ipa(work, args.output)
        print("wrote", args.output)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def command_list(args):
    work = tempfile.mkdtemp(prefix="sra-ipa-list-")
    try:
        extract_ipa(args.input, work)
        with open(os.path.join(work, args.binary), "rb") as handle:
            data = handle.read()
        print("ncmds=%d sizeofcmds=%d" % mach_header(data))
        for name in dylib_paths(data):
            print(name)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    inject = sub.add_parser("inject")
    inject.add_argument("--input", required=True)
    inject.add_argument("--output", required=True)
    inject.add_argument("--binary", required=True)
    inject.add_argument("--dylib", required=True)
    inject.add_argument("--dylib-destination", required=True)
    inject.add_argument("--load-path", required=True)
    inject.add_argument("--ldid")
    inject.add_argument("--codesign")
    inject.set_defaults(func=command_inject)
    listing = sub.add_parser("list")
    listing.add_argument("--input", required=True)
    listing.add_argument("--binary", required=True)
    listing.set_defaults(func=command_list)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
