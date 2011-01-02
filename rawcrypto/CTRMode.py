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

from .pract_crypto import AES_CTR as _AES_CTR

class CTRModeAES:
    __slots__ = ('aesctr', 'buf', 'counter')

    def __init__(self, key = None, ctrbase = None):
        self.aesctr = _AES_CTR()
        self.buf = ''
        if key:
            self.setKey(key, ctrbase)

    def setKey(self, key, ctrbase):
        self.aesctr.setKey(key)
        self.aesctr.setCounterInitial(ctrbase)
        self.counter = 0L
        self._setAESCounter()

    def _setAESCounter(self):
        blocknum = self.counter >> 4
        self.aesctr.counter_upper = (blocknum >> 64) & 0xffffffffffffffffL
        self.aesctr.counter_lower = blocknum & 0xffffffffffffffffL
        bytenum = self.counter & 0x0f
        self.buf = self.aesctr.getBlocks(32)[bytenum:]

    def getByteNumber(self):
        return self.counter

    def setByteNumber(self, ctrval):
        assert ctrval < (1L << 132)
        self.counter = ctrval
        self._setAESCounter()

    def encryptBytes(self, bytes):
        blen = len(bytes)
        if blen <= 0:
            return ''
        buf = self.buf
        if (blen + 16) > len(buf):
            newbytes = 512 + (blen - len(buf))
            buf += self.aesctr.getBlocks(newbytes // 16)
        assert len(buf) >= blen
        code = buf[0:blen]
        self.buf = buf[blen:]
        self.counter += blen
        return ''.join(map(lambda x, y: chr(ord(x) ^ ord(y)), bytes, code))

    def decryptBytes(self, bytes):
        return self.encryptBytes(bytes)
