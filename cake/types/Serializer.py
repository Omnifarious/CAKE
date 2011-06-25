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
__author__ = '$AuthorEmail$'[14:-2]
__verinfo__ = {
    'URL': '$URL$',
    'Id': '$Id$'
    }

from .longconvert import packcount as _packcount
from .longconvert import unpackcount as _unpackcount
from .longconvert import packl as _packl
from .longconvert import unpackl as _unpackl
from .errors import ParseError as _ParseError
from cakeutils import file_as_bytestr as _file_as_bytestr
from cakeutils import fullname as _fullname
import struct as _struct
# For doctests
try:
    from StringIO import StringIO as _asfile
except ImportError as e:
    from io import BytesIO as _asfile

try:
    long
except NameError:
    long = int

class Context(dict):
    """This represents anciliary data and methods needed for
    serialization or deserialization. At a minimum this will be the
    ability to read (for deserialization) or write (for serialization)
    bytes. It may also include the ability to update or compute a
    rolling checksum or hash, or set up encryption.

    Reads or writes will block until either the requested size is read
    or written, or there is an error condition that generates an
    exception.

    Contexts passed into the various serialzer derived classes do not
    need to be derived from this class. This class is merely
    documentation for the expected interface. The serialization
    function is guaranteed to not call write, and the deserialization
    function will not call read.

    Contexts also support the 'dict' interface. This allows you to add
    arbitrary data to a context for use by fields."""

    def __init__(self, *args, **kargs):
        super(Context, self).__init__(*args, **kargs)

    def read(self, size):
        """Does the same as file.read, but the size is required since
        there is no EOF concept here. Will always read exactly size
        bytes or throw an exception."""
        raise NotImplementedError()

    def write(self, buf):
        """Does the same as file.write. buf must be an instance of
        `bytes` or have a `tobytes` method."""
        raise NotImplementedError()

    def __repr__(self):
        return '<%s %s>' % (_fullname(type(self)),
                            super(Context, self).__repr__())

    def __setitem__(self, k, v):
        """This will cause additions to the context dictionary to
        cascade all the way up the context stack, if there is one."""
        super(Context, self).__setitem__(k, v)
        if hasattr(self, '_parentctx'):
            self._parentctx.__setitem__(k, v)

class ReadExhaustedError(RuntimeError):
    """Reading from a context has resulted in exhausting the all of
    the data, even data that may not have arrived yet. This means
    parsing has failed and its probably the message may have come to a
    premature end."""
    pass

class StringContext(Context):
    """This context simply creates or consumes a string. All data
    that's given to the write call goes into the string. All data that
    comes from the read call comes from the string."""

    def __init__(self, bytestr=None):
        super(StringContext, self).__init__()
        self.reset_string(bytestr)

    def read(self, size):
        ret = self._stringio.read(size)
        if len(ret) < size:
            raise ReadExhaustedError()
        return ret

    def write(self, buf):
        self._stringio.write(buf)

    def read_remaining(self):
        return self._stringio.read()

    def getvalue(self):
        """Retrieve the current value of any string being built."""
        return self._stringio.getvalue()

    def reset_string(self, newstr=None):
        """Reset the string being built to empty or being read from to
        the given value."""
        self._stringio = (_asfile(newstr) if newstr is not None else _asfile())


class NullContext(Context):
    """This context simply discards data. Its used when you need to
    use serialization to run something through a hash function, but
    don't actually care about the serialized value. As such, you
    cannot read from a NullContext."""

    def __init__(self, bytestr=None):
        super(NullContext, self).__init__()

    def read(self, size):
        raise ReadExhaustedError("NullContext is always empty")

    def write(self, buf):
        pass


class FileContext(Context):
    """This context reads or writes to a Python file object."""

    def __init__(self, fobj):
        super(FileContext, self).__init__()
        self._fobj = fobj

    def read(self, size):
        if size == 0:
            return b''
        ret = []
        bytesread = 0
        fobj = self._fobj
        while bytesread < size:
            buf = fobj.read(size)
            if len(buf) <= 0:
                raise ReadExhaustedError()
            bytesread += len(buf)
            ret.append(buf)
        return (ret[0] if (len(ret) <= 1) else b''.join(ret))

    def write(self, buf):
        self._fobj.write(buf)

class Serializer(object):
    """This is class is an abstract base class.  Derived classes, when
    instantiated, create objects that can serialize other objects of a
    particular type to a sequence of bytes, or alternately deserialize
    a sequence of bytes into an object of a particular type.

    Some classes may require a context object that implements an
    interface in excess of the standard 'read', 'write' interface in
    order to do their work.

    Since context objects have no concept of end-of-file, all types
    being read must be self-delimiting. No relying on end-of-file to
    decide when the data for your type ends."""

    __slots__ = ('__weakref__',)

    def __init__(self):
        super(Serializer, self).__init__()

    def serialize(self, context, val):
        """x.serialize(context, value) -> None

        Call the context.write method until all the bytes of the
        serialized representation of val have been written."""
        raise NotImplentedError("This is an abstract class.")

    def deserialize(self, context):
        """x.deserialize(context) -> value of the appropriate type

        Call the context.read method to fetch any bytes needed to
        deserialize. Do not fetch more bytes than are needed. There is
        no interface for putting them back."""
        raise NotImplentedError("This is an abstract class.")

class Count(Serializer):
    """This class is for positive integers that can be represented as
    a count.

    >>> testctx = StringContext()
    >>> c = Count()
    >>> c.serialize(testctx, -1)
    Traceback (most recent call last):
        ...
    ValueError: A count cannot be negative!
    >>> testctx.reset_string()
    >>> c.serialize(testctx, 0)
    >>> testctx.getvalue() == b'\\x00'
    True
    >>> testctx.reset_string()
    >>> c.serialize(testctx, 2**4080)
    Traceback (most recent call last):
        ...
    ValueError: A count must take fewer than 4080 bits to represent!
    >>> testctx.reset_string()
    >>> c.serialize(testctx, 223)
    >>> testctx.getvalue() == b'\\xdf\\x00'
    True
    >>> testctx.reset_string()
    >>> c.serialize(testctx, 26346)
    >>> testctx.getvalue() == b'\\xff\\x01\\x66\\xea'
    True
    >>> testctx.reset_string(b'\\xff\\x01\\x66\\xeaj')
    >>> v = c.deserialize(testctx)
    >>> v
    26346
    >>> testctx.read_remaining() == b'j'
    True
    """

    def __init__(self):
        super(Count, self).__init__()

    def serialize(self, context, value):
        if not isinstance(value, (int, long)):
            raise TypeError("%r must be an int or long" % (value,))
        context.write(_packcount(value))

    def deserialize(self, context):
        return _unpackcount(_file_as_bytestr(context))[0]

class SmallInt(Serializer):
    """This class is for integers that are 8, 16, 32, or 64 bits long.
    They may be signed or unsigned.  No other sizes are supported.

    >>> s = SmallInt(2, True)
    Traceback (most recent call last):
        ...
    ValueError: size is 2, must be 8, 16, 32 or 64
    >>> s = SmallInt(8, True)
    >>> testctx = StringContext()
    >>> s.serialize(testctx, 5)
    >>> b = testctx.getvalue()
    >>> b == b'\\x05'
    True
    >>> testctx.reset_string(b)
    >>> o = s.deserialize(testctx)
    >>> o = (o, testctx.read_remaining())
    >>> o == (5, b'')
    True
    >>> testctx.reset_string(b + b'z')
    >>> o = s.deserialize(testctx)
    >>> o = (o, testctx.read_remaining())
    >>> o == (5, b'z')
    True
    >>> s = SmallInt(8, True)
    >>> testctx.reset_string()
    >>> s.serialize(testctx, -5)
    >>> testctx.getvalue() == b'\\xfb'
    True
    >>> testctx.reset_string()
    >>> s = SmallInt(8, True)
    >>> s = s.serialize(testctx, 128)
    Traceback (most recent call last):
        ...
    ValueError: 128 is out of range for an signed 8 bit integer
    >>> testctx.reset_string()
    >>> s = SmallInt(64, False)
    >>> s.serialize(testctx, 2**64-1)
    >>> testctx.getvalue() == b'\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff'
    True
    >>> testctx.reset_string()
    >>> s = SmallInt(64, True)
    >>> s.serialize(testctx, -2**63)
    >>> testctx.getvalue() == b'\\x80\\x00\\x00\\x00\\x00\\x00\\x00\\x00'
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
        signed = bool(signed)
        self._signed = signed
        self._format = self._formats[(size, signed)]

    def serialize(self, context, value):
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
        context.write(ret)

    def deserialize(self, context):
        data = context.read(self._size // 8)
        try:
            result = _struct.unpack(self._format, data)[0]
            return result
        except _struct.error as err:
            raise _ParseError(err)


class CountDelimitedByteString(Serializer):
    """Serializer for a sequence of bytes prefixed by a count of the
    number of bytes in the sequence.

    >>> testctx = StringContext()
    >>> s = CountDelimitedByteString()
    >>> s.serialize(testctx, b'fred was here')
    >>> testctx.getvalue() == b'\\x0dfred was here'
    True
    >>> testctx.reset_string()
    >>> s.serialize(testctx, b'fred was here' + b'x'*1279)
    >>> testctx.getvalue() == (b'\\xe3\\x2d' + b'fred was here' + b'x'*1279)
    True
    >>> testctx.reset_string(testctx.getvalue())
    >>> v = s.deserialize(testctx)
    >>> v == b'fred was here' + b'x'*1279
    True
    >>> len(testctx.read_remaining())
    0
    >>> testctx.reset_string()
    >>> s.serialize(testctx, -5)
    Traceback (most recent call last):
        ...
    TypeError: value to serialize must be of type bytes
    """
    def __init__(self):
        super(CountDelimitedByteString, self).__init__()

    def serialize(self, context, val):
        if not isinstance(val, bytes):
            raise TypeError("value to serialize must be of type bytes")
        context.write(_packcount(len(val)))
        context.write(val)

    def deserialize(self, context):
        count = _unpackcount(_file_as_bytestr(context))[0]
        return context.read(count)


class BigUInt(Serializer):
    """Serializer for positive numbers that are very large.  It can
    also, of course, represent very small numbers, but if you are
    confident your number will remain within the range of one of the
    type supported by SmallInt, you should use it instead.

    >>> testctx = StringContext()
    >>> s = BigUInt()
    >>> s.serialize(testctx, 2**4081-1) # Too big for a count
    >>> testctx.getvalue() == (b'\\xe0\\x20\\x01' + b'\\xff'*510)
    True
    >>> testctx.reset_string(testctx.getvalue())
    >>> v = s.deserialize(testctx)
    >>> v == 2**4081-1
    True
    >>> len(testctx.read_remaining())
    0
    >>> testctx.reset_string()
    >>> s.serialize(testctx, -5)
    Traceback (most recent call last):
        ...
    ValueError: val must be >= 0
    """
    def __init__(self):
        super(BigUInt, self).__init__()
        self._myserializer = CountDelimitedByteString()

    def serialize(self, context, val):
        if not isinstance(val, (int, long)):
            raise TypeError("val must be a long or an int")
        elif val < 0:
            raise ValueError("val must be >= 0")
        bytestr = _packl(val)
        self._myserializer.serialize(context, bytestr)

    def deserialize(self, context):
        bytestr = self._myserializer.deserialize(context)
        return _unpackl(bytestr)


class FixedLengthByteString(Serializer):
    """Serializer for byte strings that are always a particular number
    of bytes."""
    def __init__(self, length):
        super(FixedLengthByteString, self).__init__()
        if not isinstance(length, (int, long)):
            raise TypeError("length must be an integer.")
        if length <= 0:
            raise ValueError("length must be greater than 0.")
        self._length = length

    def serialize(self, context, val):
        if not isinstance(val, bytes):
            raise TypeError("Can only serialize objects of type bytes")
        mylen = self._length
        vallen = len(val)
        if vallen != mylen:
            raise ValueError("val is %d bytes long and must be %d bytes" % \
                                 (vallen, mylen))
        context.write(val)

    def deserialize(self, context):
        mylen = self._length
        return context.read(mylen)


class KeyName(FixedLengthByteString):
    """Serializer for key names, which are 32 byte bytestrings."""
    def __init__(self):
        super(KeyName, self).__init__(32)


class CompoundNumbered(Serializer):
    """This class is for Serializers that serialize tuples of objects
    by calling out to sub-serializers to serialize those objects. The
    index into the tuple identifies the sub-object in question (hence
    Numbered).

    >>> testctx = StringContext()
    >>> s = CompoundNumbered(SmallInt(8, True), CountDelimitedByteString(),\
                             FixedLengthByteString(16),\
                             CompoundNumbered(BigUInt(),\
                                              SmallInt(16, False)))
    >>> s.serialize(testctx, (5, b'fred', b'x'*16, (572365, 65535)))
    >>> b = testctx.getvalue()
    >>> b == b'\\x05\\x04' + b'fredxxxxxxxxxxxxxxxx' +\
             b'\\x03\\x08\\xbb\\xcd\\xff\\xff'
    True
    >>> testctx.reset_string()
    >>> s.serialize(testctx, (5, b'fred', b'x'*16, (-5, 65536)))
    Traceback (most recent call last):
        ...
    ValueError: val must be >= 0
    >>> testctx.reset_string(b)
    >>> v = s.deserialize(testctx)
    >>> v == (5, b'fred', b'x'*16, (572365, 65535))
    True
    >>> len(testctx.read_remaining()) == 0
    True
    """
    def __init__(self, *classes):
        super(CompoundNumbered, self).__init__()
        if not all((isinstance(c, Serializer) for c in classes)):
            raise TypeError("All arguments to %r.__init__ must be derived "
                            "from %r" % (type(self), Serializer))
        self._classes = classes

    def serialize(self, context, val):
        val = tuple(val)
        if len(val) != len(self._classes):
            raise ValueError("Number of values to serialize (%d) must equal "
                             "number of types given in constructor (%d)." % \
                                 (len(val), len(self._classes)))
        for clazz, subv in zip(self._classes, val):
            clazz.serialize(context, subv)

    def deserialize(self, context):
        return tuple(clazz.deserialize(context) for clazz in self._classes)

class List(Serializer):
    """This is for a variable size list of homogeneous elements. Types
    fed in must support __len__ and iteration.

    >>> testctx = StringContext()
    >>> s = List(SmallInt(8, False))
    >>> s.serialize(testctx, [1, 2, 3])
    >>> b = testctx.getvalue()
    >>> b == b'\\x03\\x01\\x02\\x03'
    True
    >>> testctx.reset_string(b)
    >>> s.deserialize(testctx)
    [1, 2, 3]
    >>> testctx.reset_string(b)
    >>> s = List(SmallInt(8, False), sizelimit=2)
    >>> s.deserialize(testctx)
    Traceback (most recent call last):
        ...
    ValueError: deserializing a list that says it's longer (3) than the size limit (2).
    >>> testctx.reset_string()
    >>> s.serialize(testctx, [1, 2, 3])
    Traceback (most recent call last):
        ...
    ValueError: size of list (3) is over sizelimit of 2
    """
    def __init__(self, element_type, sizelimit=None):
        super(List, self).__init__()
        if not isinstance(element_type, Serializer):
            raise TypeError("element_type must be derived from %r" % \
                                (Serializer,))
        if (sizelimit is not None) and (not isinstance(sizelimit, (int, long))):
            raise TypeError("sizelimit must be an integer or None")
        self._eltype = element_type
        self._sizelimit = sizelimit
        self._elcount = Count()

    def serialize(self, context, val):
        numels = len(val)
        if numels < 0:
            raise ValueError("Nonsenical negative length.")
        if (self._sizelimit is not None) and (numels > self._sizelimit):
            raise ValueError("size of list (%u) is over sizelimit of %u" %
                             (numels, self._sizelimit))
        self._elcount.serialize(context, numels)
        for el in val:
            if numels <= 0:
                raise ValueError("len lied about how many elements there were.")
            numels -= 1
            self._eltype.serialize(context, el)
        if numels > 0:
            raise ValueError("len lied about how many elements there were.")

    def deserialize(self, context):
        numels = self._elcount.deserialize(context)
        if (self._sizelimit is not None) and (self._sizelimit < numels):
            raise ValueError("deserializing a list that says it's longer (%u) "
                             "than the size limit (%u)." % \
                                 (numels, self._sizelimit))
        # Pre-allocate the list
        lst = [None] * numels
        # Use enumerate to avoid the range/xrange mess.
        for idx, el in enumerate(lst):
            lst[idx] = self._eltype.deserialize(context)
        return lst

class DeserializeTrigger(Serializer):
    """This calls a callback with the current context and deserialized
    value on deserialization. The callback is stored in the current
    context dictionary, and it must be a callable that takes two
    arguments.

    >>> calls = []
    >>> trigger_one = lambda c, v: calls.append(('trigger_one',c,v))
    >>> trigger_two = lambda c, v: calls.append(('trigger_two',c,v))
    >>> triggered_int = DeserializeTrigger('trigger1', SmallInt(8, True))
    >>> triggered_str = DeserializeTrigger('trigger2', CountDelimitedByteString())
    >>> ctx = StringContext()
    >>> ctx['trigger1'] = trigger_one
    >>> ctx['trigger2'] = trigger_two
    >>> triggered_int.serialize(ctx, 5)
    >>> triggered_str.serialize(ctx, b'This is a byte string.')
    >>> data = ctx.getvalue()
    >>> len(calls)
    0
    >>> ctx.reset_string(data)
    >>> triggered_int.deserialize(ctx)
    5
    >>> triggered_str.deserialize(ctx) == b'This is a byte string.'
    True
    >>> tuple((c[0], c[2]) for c in calls) == \
          (('trigger_one', 5), ('trigger_two', b'This is a byte string.'))
    True
    >>> calls[0][1] is ctx
    True
    >>> calls[1][1] is ctx
    True"""
    def __init__(self, trigger_name, subfield):
        super(DeserializeTrigger, self).__init__()
        self._trigger_name = trigger_name
        self._subfield = subfield

    def serialize(self, context, val):
        self._subfield.serialize(context, val)

    def deserialize(self, context):
        retval = self._subfield.deserialize(context)
        context[self._trigger_name](context, retval)
        return retval
