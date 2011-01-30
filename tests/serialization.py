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

class SerializerTestMixin(object):
    shortfuzzlist = tuple(_genshortfuzzlist())
    longfuzzlist = tuple(_genlongfuzzlist())

    def __init__(self):
        self._values = self._badvalues = ()
        self._serializer = None

    def test_serialize_deserialize(self):
        serializer = self._serializer
        for v in self._values:
            result = serializer.serialize(v)
            self.assertIsInstance(result, bytes)
            newv, remaining = serializer.deserialize(result)
            self.assertEqual(v, newv)
            self.assertEqual(len(remaining), 0)
            newv, remaining = serializer.deserialize(memoryview(result))
            self.assertEqual(v, newv)
            self.assertEqual(len(remaining), 0)

    def test_serialize_serialize_iter(self):
        serializer = self._serializer
        for v in self._values:
            result1 = serializer.serialize(v)
            result2 = b''.join(serializer.serialize_iter(v))
            self.assertEqual(result1, result2)

    def test_bad_values(self):
        serializer = self._serializer
        for v in self._badvalues:
            with self.assertRaises((ValueError, TypeError)):
                serializer.serialize(v)

    def test_short_bytestrings(self):
        serializer = self._serializer
        for v in self._values:
            result = serializer.serialize(v)
            result = memoryview(result)
            for l in range(1, len(result)):
                with self.assertRaises(cakeerrors.NotEnoughDataError) as e:
                    serializer.deserialize(result[:l])
                e = e.exception
                self.assertLessEqual(e.dataneeded, len(result) - l)

    def test_long_bytestrings_onebyte(self):
        serializer = self._serializer
        for v in self._values:
            result = serializer.serialize(v)
            for fuzzbytes in self.shortfuzzlist:
                newv, remaining = serializer.deserialize(result + fuzzbytes)
                self.assertEqual(v, newv)
                self.assertEqual(fuzzbytes, memoryview(remaining).tobytes())

    def test_long_bytestrings_twobyte(self):
        serializer = self._serializer
        for v in self._values:
            result = serializer.serialize(v)
            for fuzzbytes in self.longfuzzlist:
                newv, remaining = serializer.deserialize(result + fuzzbytes)
                self.assertEqual(v, newv)
                self.assertEqual(fuzzbytes, memoryview(remaining).tobytes())

    def _memotest_parts(self, serializer, value, byteval, parts, infomsg):
        memo = None
        for part in parts:
            with self.assertRaises(cakeerrors.NotEnoughDataError) as e:
                newv, remaining = serializer.deserialize(byteval[0:part],
                                                         memo=memo)
            e = e.exception
            memo = e.memo
            self.assertLessEqual(e.dataneeded, len(byteval) - part, msg=infomsg)
        if memo is not None:
            newv, remaining = serializer.deserialize(byteval,
                                                     memo=memo)
            self.assertEqual(newv, value, msg=infomsg)
            self.assertEqual(len(remaining), 0, msg=infomsg)

    def test_deserialize_memo_part2(self):
        serializer = self._serializer
        randseed = int(time.time() * 1000000)
        randgen = random.Random(randseed)
        self.longMessage = True
        for v in self._values:
            result = serializer.serialize(v)
            if len(result) <= 1:
                continue
            for tries in range(0, min(len(result) - 1, 5)):
                part = randgen.randint(1, len(result) - 1)
                infomsg = 'seed == %r, v == %r, part == %r' % (randseed, v, part)
                self._memotest_parts(serializer, v, result, (part,), infomsg)

    def test_deserialize_memo_part3(self):
        serializer = self._serializer
        randseed = int(time.time() * 1000000)
        randgen = random.Random(randseed)
        self.longMessage = True
        for v in self._values:
            result = serializer.serialize(v)
            if len(result) <= 2:
                continue
            for tries in range(0, min(len(result) - 2, 5)):
                part1 = part2 = randgen.randint(1, len(result) - 1)
                if tries != 0:
                    part2 = randgen.randint(1, len(result) - 1)
                infomsg = 'seed == %r, v == %r, part1 == %r, part2 == %r' % \
                    (randseed, v, part1, part2)
                self._memotest_parts(serializer, v, result,
                                     (part1, part2), infomsg)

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

class TestCountDelimitedByteString(unittest.TestCase, SerializerTestMixin):
    def setUp(self):
        self._serializer = Serializer.CountDelimitedByteString()
        self._badvalues = (5, (2,3))
        self._values = (b'', b'George', b'Zeitgeist')

class TestLargeUnsignedInteger(unittest.TestCase, SerializerTestMixin):
    def setUp(self):
        self._serializer = Serializer.LargeUnsignedInteger()
        self._badvalues = (-3, (2,3), b'fred')
        self._values = (0, 255, 2**4080, 2**4081-1)

class TestFixedLengthByteString(unittest.TestCase, SerializerTestMixin):
    def setUp(self):
        self._serializer = Serializer.FixedLengthByteString(13)
        self._badvalues = (b'x'*12, b'x'*14, 5)
        self._values = (b'x'*13, b'0123456789abc')
