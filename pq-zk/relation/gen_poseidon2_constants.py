#!/usr/bin/env python3
"""Writes the Poseidon2 (width 24, KoalaBear) round constants for Rust and C++ from Plonky3's source.

usage: gen_poseidon2_constants.py <p3-koala-bear-0.8.0/src/poseidon2.rs>
writes pq-zk/relation/src/poseidon2_constants.rs and src/pq_migration/poseidon2_constants.h (run from the repo root)
"""
import re
import sys

P = 2**31 - 2**24 + 1
# the width-24 internal diagonal, as Plonky3 documents it
V = ['-2', '1', '2', '1/2', '3', '4', '-1/2', '-3', '-4', '1/2^8', '1/4', '1/8', '1/16', '1/32', '1/64', '1/2^24',
     '-1/2^8', '-1/8', '-1/16', '-1/32', '-1/64', '-1/2^7', '-1/2^9', '-1/2^24']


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


ini, fin, inr = (arr('KOALABEAR_POSEIDON2_RC_24_' + n) for n in ('EXTERNAL_INITIAL', 'EXTERNAL_FINAL', 'INTERNAL'))
diag = [fe(v) for v in V]
rows = lambda a: [a[i * 24:(i + 1) * 24] for i in range(len(a) // 24)]
hdr = ('// Poseidon2 (width 24) round constants for KoalaBear, generated from Plonky3 p3-koala-bear 0.8.0\n'
       '// (KOALABEAR_POSEIDON2_RC_24_*) and its width-24 internal diagonal V. Do not edit: regenerate.\n')
rs = hdr + 'pub const P: u32 = 0x%08x;\n' % P
for name, a in (('RC_INITIAL', ini), ('RC_FINAL', fin)):
    rs += 'pub const %s: [[u32; 24]; 4] = [\n' % name
    rs += ',\n'.join('    [' + ', '.join('0x%08x' % x for x in r) + ']' for r in rows(a)) + ',\n];\n'
rs += 'pub const RC_INTERNAL: [u32; 23] = [' + ', '.join('0x%08x' % x for x in inr) + '];\n'
rs += '/// The internal layer: state[i] = sum + DIAG[i] * state[i]; DIAG = ' + str(V).replace("'", "") + '\n'
rs += 'pub const DIAG: [u32; 24] = [' + ', '.join('0x%08x' % x for x in diag) + '];\n'
open('pq-zk/relation/src/poseidon2_constants.rs', 'w').write(rs)
h = hdr + '#pragma once\n#include <cstdint>\n\nnamespace pq_poseidon2\n{\nconstexpr std::uint32_t P = 0x%08xu;\n' % P
for name, a in (('RC_INITIAL', ini), ('RC_FINAL', fin)):
    h += 'constexpr std::uint32_t %s[4][24] = {\n' % name
    h += ',\n'.join('    {' + ', '.join('0x%08xu' % x for x in r) + '}' for r in rows(a)) + '};\n'
h += 'constexpr std::uint32_t RC_INTERNAL[23] = {' + ', '.join('0x%08xu' % x for x in inr) + '};\n'
h += 'constexpr std::uint32_t DIAG[24] = {' + ', '.join('0x%08xu' % x for x in diag) + '};\n}\n'
open('src/pq_migration/poseidon2_constants.h', 'w').write(h)
