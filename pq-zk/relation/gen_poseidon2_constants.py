#!/usr/bin/env python3
"""Writes the Poseidon2 (width 32, KoalaBear) round constants for Rust and C++ from Plonky3's source.

usage: gen_poseidon2_constants.py <p3-koala-bear-0.9.0-rc.2/src/poseidon2.rs>
writes pq-zk/relation/src/poseidon2_constants.rs and src/pq_migration/poseidon2_constants.h (run from the repo root)
"""
import re
import sys

P = 2**31 - 2**24 + 1
W = 32
# the width-32 internal diagonal, as Plonky3 documents it
V = ['-2', '1', '2', '1/2', '3', '4', '-1/2', '-3', '-4',
     '1/2^8', '1/4', '1/8', '1/16', '1/32', '1/64', '1/2^10', '1/2^12', '1/2^14', '1/2^16', '1/2^24',
     '-1/2^8', '-1/8', '-1/16', '-1/32', '-1/64', '-1/2^7', '-1/2^9', '-1/2^10', '-1/2^12', '-1/2^14', '-1/2^16',
     '-1/2^24']
assert len(V) == W


def fe(s):
    neg = s.startswith('-')
    s = s.lstrip('-')
    if '/' in s:
        n, d = s.split('/')
        v = int(n) * pow(eval(d.replace('^', '**')), P - 2, P) % P
    else:
        v = int(s) % P
    return (-v) % P if neg else v


src = open(sys.argv[1]).read()


def arr(name):
    i = src.index('pub const ' + name)
    return [int(x, 16) for x in re.findall(r'0x[0-9a-fA-F]+', src[i:src.index(');', i)])]


ini, fin, inr = (arr('KOALABEAR_POSEIDON2_RC_32_' + n) for n in ('EXTERNAL_INITIAL', 'EXTERNAL_FINAL', 'INTERNAL'))
diag = [fe(v) for v in V]
rows = lambda a: [a[i * W:(i + 1) * W] for i in range(len(a) // W)]
assert len(ini) == len(fin) == 4 * W and len(inr) == 31
hdr = ('// Poseidon2 (width 32) round constants for KoalaBear, generated from Plonky3 p3-koala-bear 0.9.0-rc.2\n'
       '// (KOALABEAR_POSEIDON2_RC_32_*) and its width-32 internal diagonal V. Do not edit: regenerate.\n')
rs = hdr + 'pub const P: u32 = 0x%08x;\n' % P
for name, a in (('RC_INITIAL', ini), ('RC_FINAL', fin)):
    rs += 'pub const %s: [[u32; 32]; 4] = [\n' % name
    rs += ',\n'.join('    [' + ', '.join('0x%08x' % x for x in r) + ']' for r in rows(a)) + ',\n];\n'
rs += 'pub const RC_INTERNAL: [u32; 31] = [' + ', '.join('0x%08x' % x for x in inr) + '];\n'
rs += '/// The internal layer: state[i] = sum + DIAG[i] * state[i]; DIAG = ' + str(V).replace("'", "") + '\n'
rs += 'pub const DIAG: [u32; 32] = [' + ', '.join('0x%08x' % x for x in diag) + '];\n'
open('pq-zk/relation/src/poseidon2_constants.rs', 'w').write(rs)
h = hdr + '#pragma once\n#include <cstdint>\n\nnamespace pq_poseidon2\n{\nconstexpr std::uint32_t P = 0x%08xu;\n' % P
for name, a in (('RC_INITIAL', ini), ('RC_FINAL', fin)):
    h += 'constexpr std::uint32_t %s[4][32] = {\n' % name
    h += ',\n'.join('    {' + ', '.join('0x%08xu' % x for x in r) + '}' for r in rows(a)) + '};\n'
h += 'constexpr std::uint32_t RC_INTERNAL[31] = {' + ', '.join('0x%08xu' % x for x in inr) + '};\n'
h += 'constexpr std::uint32_t DIAG[32] = {' + ', '.join('0x%08xu' % x for x in diag) + '};\n}\n'
open('src/pq_migration/poseidon2_constants.h', 'w').write(h)
