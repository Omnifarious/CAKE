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

from .BinGenerator import BinGenerator
from .Message import Message
from ..AssertionMessage import AssertionMessage as _AssertionMessageType
from .. import AdapterLib as _adlib
import struct as _struct

class AssertionMessage(Message):
    __slots__ = ('_gen')
    def __init__(self, assertmsg):
        if not isinstance(assertmsg, _AssertionMessageType):
            raise TypeError("I can only generate binary representations for objects of type %s", repr(_AssertionMessageType))
        super(AssertionMessage, self).__init__(assertmsg)
        self._gen = None
    def makeAssertionHeader(self):
        return ''.join((self._msg.assertername.rawName(),
                        _struct.pack('>QQ',
                                     self._msg.starttime,
                                     self._msg.expiretime)))
    def makeGenerator(self):
        msg = self._msg
        from rawcrypto import shad_256
        hasher = shad_256()
        d = self.makeMessageHeader()
        hasher.update(d)
        yield d
        d = self.makeAssertionHeader()
        hasher.update(d)
        yield d
        if msg.msg is None:
            raise ValueError("Can't output an assertion message with no "
                             "body.")
        for d in _adlib.getAdapter(BinGenerator, msg.msg):
            hasher.update(d)
            yield d
        hasher = hasher.digest()
        yield self.makeSignature(hasher, msg.assertername)
        self._msg = None
    def next(self):
        if self._gen:
            return self._gen.next()
        elif self._msg:
            self._gen = self.makeGenerator()
            return self._gen.next()
        else:
            raise StopIteration()

_adlib.addAdapter(BinGenerator, _AssertionMessageType, AssertionMessage)
