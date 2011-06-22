# This file is part of BirthdayCAKE - Key Addressed Crypto
# Encapsulation reference protocol implementation
#
# Copyright 2003-2010  Eric M. Hopper  <hopper@omnifarious.org>
#
# BirthdayCAKE is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.  BirthdayCAKE is distributed in the
# hope that it will be useful, but WITHOUT ANY WARRANTY; without even
# the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
# PURPOSE.  See the GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with BirthdayCAKE.  If not, see <http://www.gnu.org/licenses/>.

# Handle names in import statements the way they were meant to be.
from __future__ import absolute_import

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

try:
    intern
except NameError:
    from sys import intern

__copyright__ = intern(
    """This file is part of BirthdayCAKE - Key Addressed Crypto
Encapsulation reference protocol implementation

Copyright 2003-2010  Eric M. Hopper  <hopper@omnifarious.org>

BirthdayCAKE is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.  BirthdayCAKE is distributed in the
hope that it will be useful, but WITHOUT ANY WARRANTY; without even
the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
PURPOSE.  See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with BirthdayCAKE.  If not, see <http://www.gnu.org/licenses/>.""")

__version__ = '$Rev$'[6:-2]
__date__ = '$Date$'[7:-2]
__author__ = '$AuthorEmail$'[14:-2]
__verinfo__ = {
    'URL': '$URL$',
    'Id': '$Id$'
    }

from struct import pack as _pack
from struct import unpack as _unpack
from binascii import hexlify as _hexlify
from binascii import unhexlify as _unhexlify
from cake.types.errors import ParseError, NotEnoughDataError

def packl(lnum, padmultiple=0):
    """Packs the lnum (which must be convertable to a long) into a
    byte string 0 padded to a multiple of padmultiple bytes in size. 0
    means no padding whatsoever, so that packing 0 result in an empty
    string.  The resulting byte string is the big-endian two's
    complement representation of the passed in long.

    >>> packl(0) == b''
    True
    >>> packl(0, 1) == b'\\x00'
    True
    >>> packl(1) == b'\\x01'
    True
    >>> packl(1, 3) == b'\\x00\\x00\\x01'
    True
    >>> packl(2**31-1) == b'\\x7f\\xff\\xff\\xff'
    True
    >>> packl(2**32-1) == b'\\xff\\xff\\xff\\xff'
    True
    >>> packl(2**32) == b'\\x01\\x00\\x00\\x00\\x00'
    True
    >>> packl(2**120-1) == b'\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff'
    True
    >>> packl(2**120) == b'\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00'
    True
    >>> packl(-1) #doctest: +IGNORE_EXCEPTION_DETAIL
    Traceback (most recent call last):
      ...
    ValueError: Can only convert non-negative numbers.
    """
    if lnum == 0:
        return b'\0' * padmultiple
    elif padmultiple == 0:
        padmultiple = 1
    try:
        length = (lnum.bit_length() + 7) // 8
        remainder = length % padmultiple
        if remainder != 0:
            length += (padmultiple - remainder)
        return lnum.to_bytes(length, 'big', signed=False)
    except OverflowError:
        raise ValueError("Can only convert non-negative numbers.")
    except AttributeError:
        if lnum < 0:
            raise ValueError("Can only convert non-negative numbers.")
        s = hex(lnum)[2:]
        s = s.rstrip('L')
        if len(s) & 1:
            s = '0' + s
        s = _unhexlify(s)
        if padmultiple != 1:
            filled_so_far = len(s) % padmultiple
            if filled_so_far != 0:
                s = b'\0' * (padmultiple - filled_so_far) + s
        return s

def unpackl(bytestr):
    """Treats a byte string as a sequence of base 256 digits
    representing an unsigned integer in big-endian format and converts
    that representation into a Python integer.

    >>> unpackl(b'')
    0
    >>> unpackl(b'\\x01')
    1
    >>> unpackl(b'\\x00\\x01')
    1
    >>> unpackl(b'\\x7f\\xff\\xff\\xff') == 2147483647
    True
    >>> unpackl(b'\\xff\\xff\\xff\\xff') == 4294967295
    True
    >>> unpackl(b'\\x01\\x00\\x00\\x00\\x00') == 4294967296
    True
    >>> unpackl(b'\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff') == 1329227995784915872903807060280344575
    True
    >>> unpackl(b'\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00') == 1329227995784915872903807060280344576
    True
    """
    try:
        return int.from_bytes(bytestr, 'big', signed=False)
    except AttributeError:
        return int(_hexlify(bytestr), 16) if len(bytestr) > 0 else 0

_tobyte = (chr if bytes is str else lambda x: bytes((x,)))

MIN_COUNT_VAL = 0
MAX_COUNT_VAL = 2**4080 - 1

def packcount(count):
    """packcount(non-negative integer) -> string representing the count

    The encoding can only represent integers in the range [0,
    2**4080), so it cannot be used to handle integers of arbitrary
    size.  It is meant to represent integers that are a count of a
    thing or an idea that actually exists.

    When using a count for a message length, keep in mind that the
    count itself is variable size.  This means that the count cannot
    realistically include itself in the message length.

    >>> packcount(-1) == b'\\x00'
    Traceback (most recent call last):
      ...
    ValueError: A count cannot be negative!
    >>> packcount(0) == b'\\x00'
    True
    >>> packcount(222) == b'\\xde'
    True
    >>> packcount(223) == b'\\xdf\\x00'
    True
    >>> packcount(222 + 8192) == b'\\xfe\\xff'
    True
    >>> packcount(223 + 8192) == b'\\xff\\x01 \\xdf'
    True
    >>> packcount(2**4080-1) == b'\\xff'*512
    True
    >>> packcount(2**4080) #doctest: +IGNORE_EXCEPTION_DETAIL
    Traceback (most recent call last):
      ...
    ValueError: A count must take fewer than 4080 bits to represent!"
    """
    tobyte = _tobyte
    if count < 0:
        raise ValueError("A count cannot be negative!")
    if count < 223:
        return tobyte(count)
    elif count < (223 + 8192):
        count -= 223
        upper = count // 256
        assert upper < 32
        lower = count % 256
        return tobyte(upper + 223) + tobyte(lower)
    else:
        s = packl(count, 2)
        assert len(s) % 2 == 0
        countlen = len(s) // 2
        if countlen > 255:
            raise ValueError("A count must take fewer than 4080 bits to "
                             "represent!")
        return tobyte(255) + tobyte(countlen) + s

def unpackcount(s, off=0):
    """unpackcount(a byte string, offset in string of something
    created by packcount) -> (count value, offset of byte after count)

    See the documentation for packcount for a little more of an
    explanation.  A ValueError exception will be thrown for strings
    that don't start with a valid count value.

    >>> unpackcount(b'     ' + packcount(0) + b'f', 5) == (0, b'f')
    True
    >>> unpackcount(b'     ' + packcount(0)[:-1], 5)
    Traceback (most recent call last):
      ...
    NotEnoughDataError: 1 bytes needed - The passed in string is too short and not a valid count.
    >>> unpackcount(b'    ' + packcount(222), 4) == (222, b'')
    True
    >>> unpackcount(b'    ' + packcount(222)[:-1], 4)
    Traceback (most recent call last):
      ...
    NotEnoughDataError: 1 bytes needed - The passed in string is too short and not a valid count.
    >>> unpackcount(b'   ' + packcount(223), 3) == (223, b'')
    True
    >>> unpackcount(b'   ' + packcount(223)[:-1], 3)
    Traceback (most recent call last):
      ...
    NotEnoughDataError: 1 bytes needed - The passed in string is too short and not a valid count.
    >>> unpackcount(b'  ' + packcount(222 + 8192), 2) == (222 + 8192, b'')
    True
    >>> unpackcount(b'  ' + packcount(222 + 8192)[:-1], 2)
    Traceback (most recent call last):
      ...
    NotEnoughDataError: 1 bytes needed - The passed in string is too short and not a valid count.
    >>> unpackcount(b'  ' + packcount(223 + 8192) + b'fr', 2) == (223 + 8192, b'fr')
    True
    >>> unpackcount(b'  ' + packcount(223 + 8192)[:-1], 2)
    Traceback (most recent call last):
      ...
    NotEnoughDataError: 1 bytes needed - The passed in string is too short and not a valid count.
    >>> unpackcount(b'  ' + packcount(2**4080-1), 2) == (2**4080 - 1, b'')
    True
    >>> unpackcount(b'  ' + packcount(2**4080-1)[:-1], 2)
    Traceback (most recent call last):
      ...
    NotEnoughDataError: 1 bytes needed - The passed in string is too short and not a valid count.
    >>> unpackcount(b'  ' + packcount(2**4080-1)[:-2], 2)
    Traceback (most recent call last):
      ...
    NotEnoughDataError: 2 bytes needed - The passed in string is too short and not a valid count.
    >>> unpackcount(b'  ' + _tobyte(255) + _tobyte(0), 2)
    Traceback (most recent call last):
      ...
    ParseError: The passed in string isn't a valid count!"""
    if off != 0:
        s = s[off:]
    needed = 1
    try:
        fc = s[0]
        if isinstance(fc, bytes):
            fc = ord(fc)
        if fc < 223:
            # One byte count
            return (fc, s[1:])
        elif fc < (223 + 32):
            needed = 2
            # Two byte count
            upper_5bits = fc - 223
            lower_8bits = s[1]
            if isinstance(lower_8bits, bytes):
                lower_8bits = ord(lower_8bits)
            count = ((upper_5bits << 8) | lower_8bits) + 223
            return (count, s[2:])
        else:
            needed = 2
            # Variable length count, length in second octet
            length = s[1]
            if isinstance(length, bytes):
                length = ord(length)
            length *= 2
            if length <= 0:
                raise ParseError("The passed in string isn't a valid count!")
            needed = 2 + length
            # Force IndexError if bytestring not long enough
            count = s[1 + length]
            # Use the unpackl function to turn the octet string into a number
            count = unpackl(s[2:(2 + length)])
            # If count fits into an int, turn it into an int
            if count < 2**31:
                count = int(count)
            return (count, s[(2 + length):])
    except IndexError as e:
        raise NotEnoughDataError(needed - len(s), "The passed in string is too "
                                 "short and not a valid count.")
