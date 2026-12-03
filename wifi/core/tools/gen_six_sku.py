"""Generate the MT7927 LPI per-rate ceilings from the two version-0 board profiles."""
import argparse
import hashlib
from pathlib import Path
import re

INPUTS = (
    ('mtkwl7927_2.dat.txt','81d19f6bee81354981144aa3b5e12938a544c089ddab8be7a64f4a65eb0ee5fc'),
    ('mtkwl7927_2_1ss1t.dat.txt','7cb371ccaff80994b74e5e4bda2c223dd26d7189ab160e0d68010537ee804d59'),
)
# Windows 5.7.0.5275, group widths at VA 0x140239af0, channel table at 0x14023a220.
GROUPS = 'cck ofdm ofdm40 ofdm80 ofdm160 ofdm320 ht20 ht40 vht20 vht40 vht80 vht160 ru26 ru52 ru106 ru242 ru484 ru996 ru996x2 eht26 eht52 eht106 eht242 eht484 eht996 eht996x2 eht996x4 eht26_52 eht26_106 eht484_242 eht996_484 eht996_484_242 eht996x2_484 eht996x3 eht996x3_484'.split()
WIDTHS = [4] + [8]*6 + [9] + [12]*11 + [16]*16
CHANNELS = [i for i in range(1,234,2) if i not in (31,63,95,127,159,191,223,231)]
assert len(CHANNELS) == 109 and len(GROUPS) == len(WIDTHS) == 35 and sum(WIDTHS) == 449

def profiles(path, digest):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest: raise ValueError(f'unknown board profile: {path}')
    blocks = {}
    labels, group, rows = [], None, {}
    def finish():
        # Consecutive country labels are aliases of one physical table.
        for label in labels:
            if label[2:] in ('0D','0F') and label[:2].isalpha():
                blocks.setdefault(label[:2], []).append(rows)
    for raw in data.decode('ascii').splitlines():
        s = raw.strip()
        if not s or s.startswith('#') or s.startswith('<Ver:'): continue
        if s.startswith('['):
            if rows: finish(); labels, rows = [], {}
            labels.append(s[1:-1]); group = None
        elif s.startswith('</'): group = None
        elif s.startswith('<'):
            group = s[1:].split(',')[0].strip()
            if group not in GROUPS:
                group = None
                continue
            rows[group] = {}
        elif s.startswith('ch') and group:
            code, *cells = s.split(',')
            values = tuple(-128 if v.strip() == 'x' else int(v) for v in cells)
            width = WIDTHS[GROUPS.index(group)]
            if len(values) > width or any(v < -128 or v > 127 for v in values): raise ValueError(s)
            rows[group][int(code[2:])] = values + (127,) * (width - len(values))
    finish()
    return blocks

def generate(root, out):
    boards = [profiles(root/name, sha) for name,sha in INPUTS]
    rows, plans, domains = {}, {}, []
    for country in sorted(boards[0].keys() & boards[1].keys()):
        pair = []
        for board in boards:
            indices = []
            for ch in CHANNELS:
                row = []
                for name, width in zip(GROUPS,WIDTHS):
                    groups = [b.get(name,{}).get(ch,(127,)*width) for b in board[country]]
                    for values in zip(*groups):
                        # Windows initializes unspecified cells to 127. Only an explicit
                        # x emits 0x80. For suffix aliases use the lowest numeric
                        # limit, or the explicit device selector if all cells are sentinels.
                        limits = [v for v in values if -128 < v < 127]
                        row.append(min(limits) if limits else -128 if -128 in values else 127)
                key = tuple(row); indices.append(rows.setdefault(key,len(rows)))
            pair.append(plans.setdefault(tuple(indices),len(plans)))
        domains.append((country,*pair))
    if len(rows) >= 65536 or len(plans) >= 256: raise ValueError('profile dimensions exceed index format')
    def array(label, records):
        return label+' = {\n'+'\n'.join('    {'+','.join(map(str,r))+'},' for r in records)+'\n};\n'
    chunks=['// Generated from the two MT7927 LPI board tables by tools/gen_six_sku.py.\n#pragma once\n',
        'static constexpr uint8_t sixSkuChannels[] = {'+','.join(map(str,CHANNELS))+'};\n',
        array('static constexpr int8_t sixSkuRows[][449]',rows.keys()),
        array('static constexpr uint16_t sixSkuPlans[][109]',plans.keys()),
        'struct MtkSixSkuCountry { char country[3]; uint8_t plan[2]; };\n',
        'static constexpr MtkSixSkuCountry sixSkuCountries[] = {\n' +
        ''.join('    {"%s",{%d,%d}},\n'%r for r in domains)+'};\n']
    out.write_text(''.join(chunks))
    print(f'{len(domains)} exact LPI countries, {len(plans)} tables, {len(rows)} distinct rate rows')

if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('profiles',type=Path)
    parser.add_argument('output',type=Path)
    args=parser.parse_args()
    generate(args.profiles,args.output)
