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

import cake.types.Serializer as Serializer
import cake.types.errors as cakeerrors
import unittest
import struct
import time
import random

def _genshortfuzzlist():
    for fuzz in range(0, 256):
        yield struct.pack('B', fuzz)

def _genlongfuzzlist():
    for fuzz in range(0, 65536):
        yield struct.pack('H', fuzz)

class TestContext(Serializer.Context):
    def __init__(self, testcase):
        self._buf = []
        self._testcase = testcase

    def write(self, data):
        self._testcase.assertIsInstance(data, bytes)
        self._buf.append(data)

    def doneSerializing(self):
        self._buf = memoryview(b''.join(self._buf))

    def read(self, size):
        if size > len(self._buf):
            raise Serializer.ReadExhaustedError()
        ret = self._buf[:size].tobytes()
        self._buf = self._buf[size:]
        return ret

    def bytesRemaining(self):
        return self._buf.tobytes()

    def reset(self):
        self._buf = []

class SerializerTestMixin(object):
    shortfuzzlist = tuple(_genshortfuzzlist())
    longfuzzlist = tuple(_genlongfuzzlist())

    def __init__(self):
        self._values = self._badvalues = ()
        self._serializer = None

    def test_serialize_deserialize(self):
        serializer = self._serializer
        context = TestContext(self)
        for v in self._values:
            serializer.serialize(context, v)
            context.doneSerializing()
            newv = serializer.deserialize(context)
            self.assertEqual(v, newv)
            self.assertEqual(len(context.bytesRemaining()), 0)
            context.reset()

    def test_bad_values(self):
        serializer = self._serializer
        context = TestContext(self)
        for v in self._badvalues:
            with self.assertRaises((ValueError, TypeError)):
                serializer.serialize(context, v)
            context.reset()

    def test_short_bytestrings(self):
        serializer = self._serializer
        context = TestContext(self)
        for v in self._values:
            context.reset()
            serializer.serialize(context, v)
            context.doneSerializing()
            result = context.bytesRemaining()
            for l in range(1, len(result)):
                context.reset()
                context.write(result[:l])
                context.doneSerializing()
                with self.assertRaises(Serializer.ReadExhaustedError):
                    serializer.deserialize(context)

    def test_long_bytestrings_onebyte(self):
        serializer = self._serializer
        context = TestContext(self)
        for v in self._values:
            context.reset()
            serializer.serialize(context, v)
            context.doneSerializing()
            result = context.bytesRemaining()
            for fuzzbytes in self.shortfuzzlist:
                context.reset()
                context.write(result)
                context.write(fuzzbytes)
                context.doneSerializing()
                newv = serializer.deserialize(context)
                self.assertEqual(v, newv)
                self.assertEqual(fuzzbytes, context.bytesRemaining())

    def test_long_bytestrings_twobyte(self):
        serializer = self._serializer
        context = TestContext(self)
        for v in self._values:
            context.reset()
            serializer.serialize(context, v)
            context.doneSerializing()
            result = context.bytesRemaining()
            for fuzzbytes in self.longfuzzlist:
                context.reset()
                context.write(result)
                context.write(fuzzbytes)
                context.doneSerializing()
                newv = serializer.deserialize(context)
                self.assertEqual(v, newv)
                self.assertEqual(fuzzbytes, context.bytesRemaining())


class TestSmallIntS8(unittest.TestCase, SerializerTestMixin):
    def setUp(self):
        self._badvalues = (-129, 128, 'fred')
        self._values = (-128, 127, 0, -1, 1)
        self._serializer = Serializer.SmallInt(8, True)

class TestSmallIntU8(unittest.TestCase, SerializerTestMixin):
    def setUp(self):
        self._badvalues = (-1, 256, 'fred')
        self._values = (128, 127, 0, 255, 1)
        self._serializer = Serializer.SmallInt(8, False)

class TestSmallIntS16(unittest.TestCase, SerializerTestMixin):
    def setUp(self):
        self._badvalues = (-32769, 32768, 'fred')
        self._values = (-32768, 32767, 0, -1, 1)
        self._serializer = Serializer.SmallInt(16, True)

class TestSmallIntU16(unittest.TestCase, SerializerTestMixin):
    def setUp(self):
        self._badvalues = (-1, 65536, 'fred')
        self._values = (32768, 32767, 0, 65535, 1)
        self._serializer = Serializer.SmallInt(16, False)

class TestSmallIntS32(unittest.TestCase, SerializerTestMixin):
    def setUp(self):
        self._badvalues = (-2**31 - 1, 2**31, 'fred')
        self._values = (-2**31, 2**31 - 1, 0, -1, 1)
        self._serializer = Serializer.SmallInt(32, True)

class TestSmallIntU32(unittest.TestCase, SerializerTestMixin):
    def setUp(self):
        self._badvalues = (-1, 2**32, 'fred')
        self._values = (2**31, 2**31 - 1, 0, 2**32 - 1, 1)
        self._serializer = Serializer.SmallInt(32, False)

class TestSmallIntS64(unittest.TestCase, SerializerTestMixin):
    def setUp(self):
        self._badvalues = (-2**63 - 1, 2**63, 'fred')
        self._values = (-2**63, 2**63 - 1, 0, -1, 1)
        self._serializer = Serializer.SmallInt(64, True)

class TestSmallIntU64(unittest.TestCase, SerializerTestMixin):
    def setUp(self):
        self._badvalues = (-1, 2**64, 'fred')
        self._values = (2**63, 2**63 - 1, 0, 2**64 - 1, 1)
        self._serializer = Serializer.SmallInt(64, False)

class TestSmallIntUnsupported(unittest.TestCase):
    def test_unsupported(self):
        with self.assertRaises((ValueError, TypeError)):
            Serializer.SmallInt(7, True)
        with self.assertRaises((ValueError, TypeError)):
            Serializer.SmallInt(7, False)
        with self.assertRaises((ValueError, TypeError)):
            Serializer.SmallInt(9, True)
        with self.assertRaises((ValueError, TypeError)):
            Serializer.SmallInt(9, False)
        with self.assertRaises((ValueError, TypeError)):
            Serializer.SmallInt(15, True)
        with self.assertRaises((ValueError, TypeError)):
            Serializer.SmallInt(17, False)
        with self.assertRaises((ValueError, TypeError)):
            Serializer.SmallInt(31, False)
        with self.assertRaises((ValueError, TypeError)):
            Serializer.SmallInt(33, True)

class TestCount(unittest.TestCase, SerializerTestMixin):
    def setUp(self):
        self._badvalues = (-1, 2**4080, 'fred')
        self._values = (0, 222, 223, 222 + 8192, 223 + 8192, 2**4080 - 1)
        self._serializer = Serializer.Count()

class TestCompoundNumbered(unittest.TestCase, SerializerTestMixin):
    def setUp(self):
        self._serializer = Serializer.CompoundNumbered(
            Serializer.Count(), Serializer.SmallInt(8, False),
            Serializer.Count(), Serializer.SmallInt(32, True)
            )
        self._badvalues = ((5, 2, 3), (-5, 2, 3, -10), (5, -2, 3, -10),
                           (5, 2, -3, -10), (5, 2, 3, 2**32))
        self._values = ((2**64, 255, 0, -2**31),
                        (222, 0, 223, 2**31 - 1),
                        (223 + 8192, 127, 222 + 8192, 50))

class TestCompoundNumberedNested(unittest.TestCase, SerializerTestMixin):
    def setUp(self):
        self._serializer = Serializer.CompoundNumbered(
            Serializer.Count(),
            Serializer.CompoundNumbered(
                Serializer.Count(), Serializer.SmallInt(8, False),
                Serializer.Count(), Serializer.SmallInt(32, True)
                ),
            Serializer.SmallInt(64, False))
        self._badvalues = ((1, (5, 2, 3), 2), (1, (-5, 2, 3, -10), 2),
                           (1, (5, -2, 3, -10), 2), (1, (5, 2, -3, -10), 2),
                           (1, (5, 2, 3, 2**32), 2), (5, 2, 3, -10),
                           (-1, (5, 2, 3, -10), 2), (1, (5, 2, 3, -10), -2))
        self._values = ((1, (2**64, 255, 0, -2**31), 2),
                        (223, (222, 0, 223, 2**31 - 1), 2),
                        (223 + 8192, (223 + 8192, 127, 222 + 8192, 50), 2))

class _fake_list(object):
    def __init__(self, lenresult, lst):
        self.lenresult = lenresult
        self.lst = list(lst)
    def __len__(self):
        return self.lenresult
    def __iter__(self):
        return iter(self.lst)
    def __eq__(self, other):
        return self.lst == other

class TestList(unittest.TestCase, SerializerTestMixin):
    def setUp(self):
        self._serializer = Serializer.List(
            Serializer.CompoundNumbered(
                Serializer.SmallInt(8, False),
                Serializer.CountDelimitedByteString()
                ))
        fake_list = _fake_list
        fl1 = fake_list(4, [(5, 'fred'), (6, 'barney')])
        fl2 = fake_list(2, [(5, 'fred'), (6, 'barney'), (7, 'griselda')])
        fl3 = fake_list(2, [(5, 'fred'), (6, 'barney')])
        self._badvalues = ([(1, b'Fred', 5)], (1, b'Fred'), 76, fl1, fl2)
        self._values = ([(2, b'Barney')]*5, [], [(2, b'')]*30, fl3)

class TestListLimit(unittest.TestCase, SerializerTestMixin):
    def setUp(self):
        self._serializer = Serializer.List(
            Serializer.CompoundNumbered(
                Serializer.SmallInt(8, False),
                Serializer.CountDelimitedByteString()
                ),
            sizelimit=30)
        fake_list = _fake_list
        fl1 = fake_list(4, [(5, 'fred'), (6, 'barney')])
        fl2 = fake_list(2, [(5, 'fred'), (6, 'barney'), (7, 'griselda')])
        fl3 = fake_list(2, [(5, 'fred'), (6, 'barney')])
        self._badvalues = ([(1, b'Fred', 5)], [(1, b'Fred')] * 31, (1, b'Fred'),
                           76, fl1, fl2)
        self._values = ([(2, b'Barney')]*5, [], [(2, b'')]*30, fl3)

class TestCountDelimitedByteString(unittest.TestCase, SerializerTestMixin):
    def setUp(self):
        self._serializer = Serializer.CountDelimitedByteString()
        self._badvalues = (5, (2,3))
        self._values = (b'', b'George', b'Zeitgeist')

class TestBigUInt(unittest.TestCase, SerializerTestMixin):
    def setUp(self):
        self._serializer = Serializer.BigUInt()
        self._badvalues = (-3, (2,3), b'fred')
        self._values = (0, 255, 2**4080, 2**4081-1)

class TestFixedLengthByteString(unittest.TestCase, SerializerTestMixin):
    def setUp(self):
        self._serializer = Serializer.FixedLengthByteString(13)
        self._badvalues = (b'x'*12, b'x'*14, 5)
        self._values = (b'x'*13, b'0123456789abc')
