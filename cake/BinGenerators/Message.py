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
from ..Message import Message as _MessageType
from .. import AdapterLib as _adlib
from struct import pack as _spack
from ..types.longconvert import packcount as _packc

class Message(BinGenerator):
    __slots__ = ('_msg')
    def __init__(self, msg):
        if not isinstance(msg, _MessageType):
            raise TypeError("I can only generate binary representations for objects of type %s", repr(_MessageType))
        super(Message, self).__init__(msg)
        self._msg = msg
        if self.__class__ is Message:
            raise NotImplementedError('Need implementation specific for type %s' % repr(_MessageType))
    def makeMessageHeader(self):
        msg = self._msg
        data = [None] * 3
        data[0] = _packc(msg.protocol)
        flags = (msg.msg_class << 1) | ((msg.encrypted and 1) or 0)
        data[1] = _spack('>H', flags)
        data[2] = _packc(msg.msg_type)
        return ''.join(data)
    def makeSignature(self, msghash, signername):
        from cake.Graphologist import Graphologist
        g = Graphologist(signername)
        sig = g.sign(msghash)
        siglen = _packc(len(sig))
        return ''.join((siglen, sig))

_adlib.addAdapter(BinGenerator, _MessageType, Message)
