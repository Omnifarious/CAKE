# $Id$
# $URL$

from struct import pack as _pack
from struct import unpack as _unpack

def packl(lnum, pad = 1):
    count = 0
    l = []
    while lnum > 0:
        l.append(lnum & 0xffffffffffffffffL)
        count += 1
        lnum >>= 64
    if count <= 0:
        return '\0' * pad
    elif pad >= 8:
        lens = 8 * count % pad
        pad = ((lens != 0) and (pad - lens)) or 0
        l.append('>' + 'x' * pad + 'Q' * count)
        l.reverse()
        return apply(_pack, l)
    else:
        l.append('>' + 'Q' * count)
        l.reverse()
        s = apply(_pack, l).lstrip('\0')
        lens = len(s)
        if (lens % pad) != 0:
            return '\0' * (pad - lens % pad) + s
        else:
            return s

def unpackl(s):
    n = 0L
    if len(s) <= 0:
        return n
    count8 = len(s) / 8
    count1 = len(s) % 8
    upfmt = '>' + 'Q' * count8 + 'B' * count1
    l = _unpack(upfmt, s)
    for val in l[0:count8]:
        n <<= 64
        n |= val
    for val in l[count8:]:
        n <<= 8
        n |= val
    return n

import time

def clock_func(func, reps = 1):
    t1 = time.time()
    for i in xrange(0, reps):
        func()
    t2 = time.time()
    return (t2 - t1, t1, t2)
