# CAKE - Key Adressed Crypto Encapsulation reference protocol implementation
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

from __future__ import generators

__copyright__ = intern(
    """CAKE - Key Adressed Crypto Encapsulation sample protocol implementation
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

__version__ = '$Rev$'
__date__ = '$Date$'
__author__ = '$Author$'
__verinfo__ = {
    'URL': '$URL$',
    'Id': '$Id$'
    }

from BinGenerator import BinGenerator
from Message import Message
from cake.AssertionMessage import AssertionMessage as _AssertionMessageType
import cake.AdapterLib as _adlib
import struct as _struct

class AssertionMessage(Message):
    __slots__ = ('_msg', '_gen')
    def __init__(self, assertmsg):
        if not isinstance(assertmsg, _AssertionMessageType):
            raise TypeError("I can only generate binary representations for objects of type %s", repr(_AssertionMessageType))
        super(AssertionMessage, self).__init__(assertmsg)
        self._msg = assertmsg
        self._gen = None
    def makeAssertionHeader(self):
        return ''.join((self._msg.assertername,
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
