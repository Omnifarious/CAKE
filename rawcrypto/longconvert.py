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
    count8 = len(s) // 8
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

def packcount(count):
    """packcount(non-negative integer) -> string representing the count

The count cannot be less than 0.  The encoding is designed so that if
the count is a message length, a very small percentage of the total
message will be consumed by the count.

It is suggested that the message length itself not be counted as part
of the message length.  This means that counts of 0 should be
sensible, and indicate a message with no content.

This function should NOT be used for values that are really arbitrary
sized integers.  The maximum sized integer that this function can
represent is 4080 bits.  Public key values will most likely exceed
this.  To store a public key (or other arbitrary sized integer) value,
encode that value in some other way (perhaps using packl), then use
this function to encode the length of that encoding."""
    if count < 0:
        raise RangeError("A count cannot be negative!")
    if count < 223:
        return chr(count)
    elif count < (223 + 8192):
        count -= 223
        upper = count // 256
        assert upper < 32
        lower = count % 256
        return chr(upper + 223) + chr(lower)
    else:
        s = packl(count, 2)
        assert len(s) % 2 == 0
        countlen = len(s) // 2
        if countlen > 255:
            raise RangeError("A count must take fewer than 4080 bits to represent!")
        return chr(255) + chr(countlen) + s

def unpackcount(s):
    """unpackcount(a string beginning with something created by packcount) -> a tuple
    the tuple is (count, remainder of s).

See the documentation for packcount for a little more of an
explanation.  A ValueError exception will be thrown for strings that
don't start with a valid count value."""
    fc = ord(s[0])
    if fc < 223:
        return (fc, s[1:])
    elif fc < (223 + 32):
        upper = fc - 223
        lower = ord(s[1])
        count = ((upper << 8) | lower) + 223
        return (count, s[2:])
    else:
        length = ord(s[1]) * 2
        if length <= 0:
            raise ValueError("The passed in string isn't a valid count!")
        length += 2
        if length > len(s):
            raise ValueError("The passed in string is too short, and isn't a valid count.")
        count = unpackl(s[2:length])
        if count < 2**31:
            count = int(count)
        return (count, s[length:])

from time import time as _time

def clock_func(func, reps = 1):
    t1 = _time()
    for i in xrange(0, reps):
        func()
    t2 = _time()
    return (t2 - t1, t1, t2)
