#!/usr/bin/env python3
"""Check the actual Vita SDK pre-link import stubs against kernel exports.

No dependency on symbol names or source-code grep. Vita SDK ELF stubs are
16 bytes: import flags, library NID, function NID, ARM nop. VELF conversion
replaces these words with executable placeholders, so use the original ELF.
"""
import argparse
from pathlib import Path
import re
import struct

LIBS = ('SceVitaTailnetResidentDiag', 'VitaTailnetWakeObserve')


def exports(path):
    result = {}
    lib = None
    for line in path.read_text().splitlines():
        m = re.fullmatch(r'      (\w+):', line)
        if m:
            lib = m.group(1) if m.group(1) in LIBS else None
        if not lib:
            continue
        m = re.fullmatch(r'        nid: (0x[0-9a-fA-F]+)', line)
        if m:
            result[lib] = (int(m.group(1), 16), set())
        m = re.fullmatch(r'          \w+: (0x[0-9a-fA-F]+)', line)
        if m:
            result[lib][1].add(int(m.group(1), 16))
    assert set(result) == set(LIBS), 'missing export library'
    return result


def elf_sections(path):
    data = path.read_bytes()
    if data[:7] != b'\x7fELF\x01\x01\x01':
        raise ValueError(f'{path}: expected little-endian ELF32')
    off = struct.unpack_from('<I', data, 32)[0]
    size, num, str_index = struct.unpack_from('<HHH', data, 46)
    assert size == 40 and 0 < num and str_index < num
    sections = [struct.unpack_from('<10I', data, off + size*i) for i in range(num)]
    strings = sections[str_index]
    names = data[strings[4]:strings[4]+strings[5]]
    for section in sections:
        name = names[section[0]:].split(b'\0', 1)[0].decode('ascii')
        if name.startswith('.vitalink.fstubs.'):
            yield name.rsplit('.', 1)[-1], data[section[4]:section[4]+section[5]]


def check(path, available):
    count = 0
    missing = []
    for lib, data in elf_sections(path):
        if lib not in LIBS:
            continue
        assert len(data) % 16 == 0, f'{path}: malformed stubs'
        for flags, nid, fn, nop in struct.iter_unpack('<IIII', data):
            assert nop == 0xe320f000, f'{path}: unexpected stub encoding'
            count += 1
            expected_lib, funcs = available[lib]
            if nid != expected_lib or fn not in funcs:
                missing.append(f'{lib}:{nid:08x}/{fn:08x} flags={flags:08x}')
    assert count, f'{path}: no Tailnet imports found'
    return count, missing


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('exports', type=Path)
    parser.add_argument('clients', nargs='+', type=Path)
    args = parser.parse_args()
    available = exports(args.exports)
    failed = False
    for path in args.clients:
        count, missing = check(path, available)
        print(f'{path}: {count-len(missing)}/{count} imports resolved')
        for entry in missing:
            print('  MISSING', entry)
        failed |= bool(missing)
    return int(failed)


if __name__ == '__main__':
    raise SystemExit(main())
