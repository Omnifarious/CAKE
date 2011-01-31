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
from .longconvert import packl as _packl
from .longconvert import unpackl as _unpackl
from .errors import NotEnoughDataError as _NotEnoughDataError
import struct as _struct
import itertools as _itertools

try:
    long
except NameError:
    long = int

class Serializer(object):
    """This is class is an abstract base class.  Derived classes, when
    instantiated, create objects that can serialize other objects of a
    particular type to a sequence of bytes, or alternately deserialize
    a sequence of bytes into an object of a particular type."""

    __slots__ = ('__weakref__',)

    def __init__(self):
        super(Serializer, self).__init__()

    # Default implementations of both serialize and serialize_iter so
    # derived classes can implement whichever one they is most
    # convenient and the other will have a default implentation in
    # terms of the implmented one.
    def serialize(self, val):
        """x.serialize(value) -> b'serialized value'

        This is implemented in terms of serialize_iter by default.

        It is suggested that derived classes only implement serialize
        or serialize_iter and implement one in terms of the other."""
        if self.__class__ is Serializer:
            raise NotImplentedError("This is an abstract class.")
        return b''.join(x for x in self.serialize_iter(val))

    # See comment for serialize
    def serialize_iter(self, val):
        """x.serialize_iter(value) -> an iterator over the bytes
        sequences making p the seralized version of value."""
        if self.__class__ is Serializer:
            raise NotImplentedError("This is an abstract class.")
        return iter((self.serialize(val),))

    def deserialize(self, data, memo=None):
        """x.deserialize(data, [memo]) ->
        (value of the appropriate type, memoryview(remaining_data))

        data must be of type 'bytes', or 'memoryview'.  The memo must
        be a value extracted from a previous NotEnoughDataError.

        It is undefined what happens if you use memo and do not pass
        the same data (plus some possible extra data on the end) into
        deserialize that you originally passed in when you got the
        NotEnoughDataError you extracted the memo from.

        May raise a ParseError if there is a problem with the data.
        If the failure was because the parser ran out of data before
        parsing was finished, this is required to be a
        NotEnoughDataError."""
        return self._deserialize(data if not isinstance(data, bytes) \
                                     else memoryview(data),
                                 memo)

    def _deserialize(self, memview, memo=None):
        """x._deserialize(memoryview) ->
        (value of the appropriate type, memoryview(remaining_data))

        Exactly like deserialize, except a memoryview object is
        required.  deserialize is implemented in terms of
        _deserialize.  Derived classes are expected to override
        _deserialize."""
        raise NotImplentedError("This is an abstract class.")

class Count(Serializer):
    """This class is for positive integers that can be represented as
    a count.

    >>> c = Count()
    >>> c.serialize(-1)
    Traceback (most recent call last):
        ...
    ValueError: A count cannot be negative!
    >>> c.serialize(0) == b'\\x00'
    True
    >>> c.serialize(2**4080)
    Traceback (most recent call last):
        ...
    ValueError: A count must take fewer than 4080 bits to represent!
    >>> c.serialize(223) == b'\\xdf\\x00'
    True
    >>> c.serialize(26346) == b'\\xff\\x01\\x66\\xea'
    True
    >>> v, b = c.deserialize(b'\\xff\\x01\\x66\\xeaj')
    >>> v
    26346
    >>> b.tobytes() == b'j'
    True
    """

    def __init__(self):
        super(Count, self).__init__()

    def serialize(self, value):
        if not isinstance(value, (int, long)):
            raise TypeError("%r must be an int or long" % (value,))
        return _packcount(value)

    def _deserialize(self, memview, memo=None):
        return _unpackcount(memview, memo)

class SmallInt(Serializer):
    """This class is for integers that are 8, 16, 32, or 64 bits long.
    They may be signed or unsigned.  No other sizes are supported.

    >>> s = SmallInt(2, True)
    Traceback (most recent call last):
        ...
    ValueError: size is 2, must be 8, 16, 32 or 64
    >>> s = SmallInt(8, True)
    >>> b = list(s.serialize_iter(5))
    >>> b == [b'\\x05']
    True
    >>> o = s.deserialize(b''.join(b))
    >>> o = (o[0], o[1].tobytes())
    >>> o == (5, b'')
    True
    >>> o = s.deserialize(b''.join(b) + b'z')
    >>> o = (o[0], o[1].tobytes())
    >>> o == (5, b'z')
    True
    >>> s = SmallInt(8, True)
    >>> b = s.serialize(-5)
    >>> b == b'\\xfb'
    True
    >>> s = SmallInt(8, True)
    >>> s = s.serialize(128)
    Traceback (most recent call last):
        ...
    ValueError: 128 is out of range for an signed 8 bit integer
    >>> s = SmallInt(64, False)
    >>> b = s.serialize(2**64-1)
    >>> b == b'\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff'
    True
    >>> s = SmallInt(64, True)
    >>> b = s.serialize(-2**63)
    >>> b == b'\\x80\\x00\\x00\\x00\\x00\\x00\\x00\\x00'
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

    __slots__ = ('_size', '_signed', '_low', '_high', '_format')

    def __init__(self, size, signed):
        if size not in (8, 16, 32, 64):
            raise ValueError("size is %d, must be 8, 16, 32 or 64" % (size,))
        self._size = size
        self._signed = bool(signed)
        self._format = self._formats[(size, signed)]

    def serialize(self, value):
        if not isinstance(value, (int, long)):
            raise TypeError("%r must be an int or long" % (value,))
        value = int(value)
        try:
            ret = _struct.pack(self._format, value)
        except _struct.error:
            raise ValueError("%d is out of range for an %ssigned %d bit "
                             "integer" % (value,
                                          ("un" if not self._signed else ""),
                                          self._size))
        return ret

    def _deserialize(self, memview, memo=None):
        numbytes = self._size // 8
        if len(memview) < numbytes:
            raise _NotEnoughDataError((self._size // 8) - len(memview))
        else:
            data = memview[0:numbytes].tobytes()
            remaining = memview[numbytes:]
            try:
                result = _struct.unpack(self._format, data)[0]
                return result, remaining
            except _struct.error as err:
                raise ParseErrror(err)


class CountDelimitedByteString(Serializer):
    """Serializer for a sequence of bytes prefixed by a count of the
    number of bytes in the sequence.

    >>> s = CountDelimitedByteString()
    >>> b = s.serialize(b'fred was here')
    >>> b == b'\\x0dfred was here'
    True
    >>> b = s.serialize(b'fred was here' + b'x'*1279)
    >>> b == (b'\\xe3\\x2d' + b'fred was here' + b'x'*1279)
    True
    >>> v, r = s.deserialize(b)
    >>> v == b'fred was here' + b'x'*1279
    True
    >>> len(r)
    0
    >>> s.serialize(-5)
    Traceback (most recent call last):
        ...
    TypeError: val must be of type bytes or memoryview
    """
    def __init__(self):
        super(CountDelimitedByteString, self).__init__()

    def serialize_iter(self, val):
        if not isinstance(val, (bytes, memoryview)):
            raise TypeError("val must be of type bytes or memoryview")
        yield _packcount(len(val))
        yield val if not isinstance(val, memoryview) else val.tobytes()

    def _deserialize(self, memview, memo=None):
        count, memview = _unpackcount(memview)
        if len(memview) < count:
            raise _NotEnoughDataError(count - len(memview))
        else:
            return memview[:count].tobytes(), memview[count:]

class BigUInt(Serializer):
    """Serializer for positive numbers that are very large.  It can
    also, of course, represent very small numbers, but if you are
    confident your number will remain within the range of one of the
    type supported by SmallInt, you should use it instead.

    >>> s = BigUInt()
    >>> b = s.serialize(2**4081-1) # Too big for a count
    >>> b == (b'\\xe0\\x20\\x01' + b'\\xff'*510)
    True
    >>> v, r = s.deserialize(b)
    >>> v == 2**4081-1
    True
    >>> len(r) == 0
    True
    >>> s.serialize(-5)
    Traceback (most recent call last):
        ...
    ValueError: val must be >= 0
    """
    def __init__(self):
        super(BigUInt, self).__init__()
        self._myserializer = CountDelimitedByteString()

    def serialize_iter(self, val):
        if not isinstance(val, (int, long)):
            raise TypeError("val must be a long or an int")
        elif val < 0:
            raise ValueError("val must be >= 0")
        bytestr = _packl(val)
        return self._myserializer.serialize_iter(bytestr)

    def _deserialize(self, memview, memo=None):
        bytestr, remaining = self._myserializer.deserialize(memview, memo)
        return _unpackl(bytestr), remaining


class FixedLengthByteString(Serializer):
    """Serializer for byte strings that are always a particular number
    of bytes."""
    def __init__(self, length):
        super(FixedLengthByteString, self).__init__()
        if not isinstance(length, (int, long)):
            raise TypeError("length must be an integer.")
        self._length = length

    def serialize(self, val):
        if not isinstance(val, (bytes, memoryview)):
            raise TypeError("Can only serialize bytes or memoryview objects")
        mylen = self._length
        vallen = len(val)
        if vallen != mylen:
            raise ValueError("val is %d bytes long and must be %d bytes" % \
                                 (vallen, mylen))
        return val if isinstance(val, bytes) else val.tobytes()

    def _deserialize(self, val, memo=None):
        mylen = self._length
        vallen = len(val)
        if vallen < mylen:
            raise _NotEnoughDataError(mylen - vallen)
        return val[:mylen].tobytes(), val[mylen:]


class CompoundNumbered(Serializer):
    """This class is for Serializers that serialize tuples of objects
    by calling out to sub-serializers to serialize those objects. The
    index into the tuple identifies the sub-object in question (hence
    Numbered).

    >>> s = CompoundNumbered(SmallInt(8, True), CountDelimitedByteString(),\
                             FixedLengthByteString(16),\
                             CompoundNumbered(BigUInt(),\
                                              SmallInt(16, False)))
    >>> b = s.serialize((5, b'fred', b'x'*16, (572365, 65535)))
    >>> b == b'\\x05\\x04' + b'fredxxxxxxxxxxxxxxxx' +\
             b'\\x03\\x08\\xbb\\xcd\\xff\\xff'
    True
    >>> s.serialize((5, b'fred', b'x'*16, (-5, 65536)))
    Traceback (most recent call last):
        ...
    ValueError: val must be >= 0
    >>> v, r = s.deserialize(b)
    >>> v == (5, b'fred', b'x'*16, (572365, 65535))
    True
    >>> len(r) == 0
    True
    """
    def __init__(self, *classes):
        super(CompoundNumbered, self).__init__()
        if not all((isinstance(c, Serializer) for c in classes)):
            raise TypeError("All arguments to %r.__init__ must be derived "
                            "from %r" % (type(self), Serializer))
        self._classes = classes

    def serialize_iter(self, val):
        val = tuple(val)
        if len(val) != len(self._classes):
            raise ValueError("Number of values to serialize (%d) must equal "
                             "number of types given in constructor (%d)." % \
                                 (len(val), len(self._classes)))
        ch = _itertools.chain
        iz = _itertools.izip
        return ch(*(c.serialize_iter(v) for c, v in iz(self._classes, val)))

    def _deserialize(self, memview, memo=None):
        if memo != None:
            processed = memo[0]
            classes = self._classes[len(processed):]
            bytesused = memo[1]
            submemo = memo[2]
            memview = memview[bytesused:]
        else:
            classes = self._classes
            processed = []
            submemo = None
            bytesused = 0
        for c in classes:
            if len(memview) <= 0:
                raise _NotEnoughDataError(1, memo=(processed, bytesused,
                                                   submemo))
            curbytes = len(memview)
            try:
                res, memview = c.deserialize(memview, submemo)
                submemo = None
            except _NotEnoughDataError as e:
                raise _NotEnoughDataError(e.dataneeded, memo=(processed,
                                                              bytesused,
                                                              e.memo))
            processed.append(res)
            bytesused += (curbytes - len(memview))
        return tuple(processed), memview
