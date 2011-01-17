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
__author__ = '$Author$'[9:-2]
__verinfo__ = {
    'URL': '$URL$',
    'Id': '$Id$'
    }

from .longconvert import packcount as _packcount
from .longconvert import unpackcount as _unpackcount
import struct

class Serializeable(object):
    """Things that implement this interface are expected to produce an
    iterator returning bytes or memorview objects that can be
    concatenated and fed to the from_memoryview method to reproduce
    the object."""

    def __init__(self):
        super(Serializeable, self).__init__()

    def __iter__(self):
        """Should return an iterator yielding objects of type bytes or
        memoryview (where the memoryview is of bytes)."""
        return iter(())

    @staticmethod
    def from_memoryview(memview, memo=None):
        """Can also take a 'bytes', but will convert it to a
        memoryview.  This function will return a tuple of the new
        object, and a memorview of all the bytes not consumed in
        deserialzation.

        This may raise a ParseError if there is some error in
        deserialization.  If there is simply not enough data to
        properly deserialize, it may raise a NotEnoughDataError (which
        is a subclass of ParseErrror).

        If it raises NotEnoughDataError, that exception object may
        contain a memo that can be passed back into this function to
        start where the function left off.  That exception object
        should also contain a hint of how many more bytes are needed
        before deserialization has a chance of working."""
        raise NotImplentedError()

class CompoundSerializable(Serializeable):
    """This class is for Serializable objects that themselves consist
    of Serializable objects."""

    def __init__(self):
        super(CompoundSerializable, self).__init__()

    def __iter__(self):
        return (b for b in (s for s in self.iterSubs()))

    def iterSubs(self):
        """This will return an iterator yielding all the Serializeable
        objects this CompoundSerializeable object is composed of."""
        return iter(())

class Count(Serializeable):
    """This class is for positive integers that can be represented as
    a count.

    >>> c = Count(-1)
    Traceback (most recent call last):
        ...
    ValueError: Invalid count -1.
    >>> c = Count(0)
    >>> list(c) == [b'\\x00']
    True
    >>> c = Count(2**4080) #doctest: +ELLIPSIS
    Traceback (most recent call last):
        ...
    ValueError: Invalid count ...
    >>> c = Count(223)
    >>> list(c) == [b'\\xdf\\x00']
    True
    >>> c = Count(26346)
    >>> list(c) == [b'\\xff\\x01\\x66\\xea']
    True
    >>> (c, b) = Count.from_memoryview(b'\\xff\\x01\\x66\\xeaj')
    >>> c.count
    26346
    >>> b.tobytes() == b'j'
    True
    """

    def __init__(self, count):
        super(Count, self).__init__()
        count = int(count)
        if (count < 0) or (count >= 2**4080):
            raise ValueError("Invalid count %d." % (count,))
        self._count = count

    def __iter__(self):
        return (x for x in (_packcount(self._count),))

    @property
    def count(self):
        return self._count

    @staticmethod
    def from_memoryview(memview, memo=None):
        result = _unpackcount(memview, memo)
        return (Count(result[0]), result[1])

class SmallInt(Serializeable):
    """This class is for integers that are 8, 16, 32, or 64 bits long.
    They may be signed or unsigned.  No other sizes are supported.

    >>> s = SmallInt(2, True, 5)
    Traceback (most recent call last):
        ...
    ValueError: size is 2, must be 8, 16, 32 or 64
    >>> s = SmallInt(8, True, 5)
    >>> list(s) == [b'\\x05']
    True
    >>> s = SmallInt(8, True, -5)
    >>> list(s) == [b'\\xfb']
    True
    >>> s = SmallInt(8, True, 128)
    Traceback (most recent call last):
        ...
    ValueError: 128 is out of range for an signed 8 bit integer
    >>> s = SmallInt(8, False, 128)
    >>> list(s) == [b'\\x80']
    True
    >>> s = SmallInt(64, False, 2**64-1)
    >>> list(s) == [b'\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff']
    True
    >>> s = SmallInt(64, True, -2**63)
    >>> list(s) == [b'\\x80\\x00\\x00\\x00\\x00\\x00\\x00\\x00']
    True
    >>> s = SmallInt(16, True, -257)
    >>> list(s) == [b'\\xfe\\xff']
    True
    >>> s = SmallInt(16, False, -257)
    Traceback (most recent call last):
        ...
    ValueError: -257 is out of range for an unsigned 16 bit integer
    >>> s = SmallInt(32, True, -257)
    >>> list(s) == [b'\xff\xff\\xfe\\xff']
    True
    """

    _formats = dict((
            ((8, True),   '>b'),
            ((8, False),  '>B'),
            ((16, True),  '>h'),
            ((16, False), '>H'),
            ((32, True),  '>i'),
            ((32, False), '>I'),
            ((64, True),  '>q'),
            ((64, False), '>Q')
        ))

    def __init__(self, size, signed, value):
        if size not in (8, 16, 32, 64):
            raise ValueError("size is %d, must be 8, 16, 32 or 64" % (size,))
        value = int(value)
        signed = bool(signed)
        if signed:
            low = -(2**(size-1))
            high = -(low + 1)
        else:
            low = 0
            high = 2**size - 1
        if (value < low) or (value > high):
            raise ValueError("%d is out of range for an %ssigned %d bit "
                             "integer" % (value, ("un" if not signed else ""),
                                          size))
        self._format = self._formats[(size, signed)]
        self._value = int(value)

    def __iter__(self):
        result = struct.pack(self._format, self._value)
        return (x for x in (result,))
