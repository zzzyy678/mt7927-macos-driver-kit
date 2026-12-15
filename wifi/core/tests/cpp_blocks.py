# SPDX-License-Identifier: ISC
# Adapted from watchthelight, mtkwlan tests/rateinfo_host/extract.py.
"""Locate literal C++ blocks for host tests without counting braces in comments or strings."""

def mask(text):
    """Replace comments and string/char literals with spaces, keeping offsets and newlines."""
    out = list(text)
    i, n = 0, len(text)
    state = None
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ''
        if state is None:
            if c == '/' and nxt == '/':
                state = 'line'
                out[i] = out[i + 1] = ' '
                i += 2
                continue
            if c == '/' and nxt == '*':
                state = 'block'
                out[i] = out[i + 1] = ' '
                i += 2
                continue
            if c == '"' or c == "'":
                state = c
                i += 1
                continue
            i += 1
            continue
        if state == 'line':
            if c == '\n':
                state = None
            else:
                out[i] = ' '
            i += 1
            continue
        if state == 'block':
            if c == '*' and nxt == '/':
                out[i] = out[i + 1] = ' '
                state = None
                i += 2
                continue
            if c != '\n':
                out[i] = ' '
            i += 1
            continue
        # string or char literal
        if c == '\\':
            out[i] = ' '
            if i + 1 < n and text[i + 1] != '\n':
                out[i + 1] = ' '
            i += 2
            continue
        if c == state:
            state = None
            i += 1
            continue
        if c != '\n':
            out[i] = ' '
        i += 1
    return ''.join(out)


def block_span(text, masked, needle):
    """Return (start, end) of a brace block, end exclusive of the closing brace."""
    start = text.index(needle)
    open_at = masked.index('{', start)
    depth = 0
    for k in range(open_at, len(masked)):
        if masked[k] == '{':
            depth += 1
        elif masked[k] == '}':
            depth -= 1
            if depth == 0:
                return start, k + 1
    raise SystemExit('extract: unbalanced braces after %r' % needle)
