# CAKE - Key Addressed Crypto Encapsulation reference protocol implementation
# Copyright (C) 2003  Eric M. Hopper  <hopper@omnifarious.org>
#
# This program is free software; you can redistribute it and/or modify it under
# the terms of the GNU General Public License as published by the Free Software
# Foundation; either version 2 of the License, or (at your option) any later
# version.
#
# This program is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
# FOR A PARTICULAR PURPOSE.  See the GNU General Public License for more
# details.
#
# You should have received a copy of the GNU General Public License along with
# this program; if not, write to the Free Software Foundation, Inc., 59 Temple
# Place, Suite 330, Boston, MA 02111-1307 USA

"""This module contains functions for converting large non-negative
integers to platform independent strings (byte arrays) and back again.

The module divides large numbers into two categories.  The first is of
arbitrary size, the second is intended to count something that
actually exists.

When you just want to take some random integer and encode it, use the
functions for dealing with the first sort, which are:

packl
unpackl

When you want to encode a message length, protocol number, type
number, or some other value that's a count of something (like bytes,
protocols or types), use these two functions:

packcount
unpackcount

A count includes its own length in the encoding, whereas the encoding
of a simple integer does not.  It is common to place a count of the
bytes in an integer before the integer itself.  It's encouraged for a
count that counts the size of another part of the message to always
count octets, not bits or some other value."""

__copyright__ = intern(
    """CAKE - Key Addressed Crypto Encapsulation sample protocol implementation
Copyright (C) 2003  Eric M. Hopper  <hopper@omnifarious.org>

This program is free software; you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation; either version 2 of the License, or (at your option) any later
version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
PARTICULAR PURPOSE.  See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with
this program; if not, write to the Free Software Foundation, Inc., 59 Temple
Place, Suite 330, Boston, MA 02111-1307 USA""")

__version__ = '$Rev$'[6:-2]
__date__ = '$Date$'[7:-2]
__author__ = '$Author$'[9:-2]
__verinfo__ = {
    'URL': '$URL$',
    'Id': '$Id$'
    }

from struct import pack as _pack
from struct import unpack as _unpack

def packl(lnum, pad = 1):
    if lnum < 0:
        raise RangeError("Cannot use packl to convert a negative integer "
                         "to a string.")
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
        return _pack(*l)
    else:
        l.append('>' + 'Q' * count)
        l.reverse()
        s = _pack(*l).lstrip('\0')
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
            raise RangeError("A count must take fewer than 4080 bits to "
                             "represent!")
        return chr(255) + chr(countlen) + s

def unpackcount_off(s, off = 0):
    """unpackcount(a string, offset in string of something created by packcount)
   -> a tuple
     the tuple is (count, offset of byte after count).

See the documentation for packcount for a little more of an
explanation.  A ValueError exception will be thrown for strings that
don't start with a valid count value."""
    fc = ord(s[off])
    if fc < 223:
        # One byte count
        return (fc, off + 1)
    elif fc < (223 + 32):
        # Two byte count
        if 2 > (len(s) - off):
            raise ValueError("The passed in string is too short, and isn't "
                             "a valid count.")
        upper_5bits = fc - 223
        lower_8bits = ord(s[off + 1])
        count = ((upper_5bits << 8) | lower_8bits) + 223
        return (count, off + 2)
    else:
        # Variable length count, length in second octet
        if 2 > (len(s) - off):
            raise ValueError("The passed in string is too short, and isn't "
                             "a valid count.")
        length = ord(s[off + 1]) * 2
        if length <= 0:
            raise ValueError("The passed in string isn't a valid count!")
        # Skip past length of count itself
        off += 2
        # Enough octets for rest of count?
        if length > (len(s) - off):
            raise ValueError("The passed in string is too short, and isn't "
                             "a valid count.")
        # Use the handy unpackl function to turn the octet string into a number
        count = unpackl(s[off:(off + length)])
        # If count fits into an int, turn it into an int
        if count < 2**31:
            count = int(count)
        return (count, off + length)

def unpackcount(s):
    """unpackcount(a string beginning with something created by packcount) -> a tuple
    the tuple is (count, remainder of s).

See the documentation for packcount for a little more of an
explanation.  A ValueError exception will be thrown for strings that
don't start with a valid count value."""
    (count, newoff) = unpackcount_off(s, 0)
    return (count, s[newoff:])

from time import time as _time

def clock_func(func, reps = 1):
    t1 = _time()
    for i in xrange(0, reps):
        func()
    t2 = _time()
    return (t2 - t1, t1, t2)
