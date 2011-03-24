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

from .pract_crypto import AES_CTR as _AES_CTR

class CTRModeAES(object):
    """This class is for encrypting things using AES CTR mode.

    For a good discussion of CTR mode, see this link to Wikipedia:

    http://en.wikipedia.org/wiki/Block_cipher_modes_of_operation#Counter_.28CTR.29

    The 'key' parameter is 256 bits (32 bytes) long, and is used as
    the key for the AES block cipher. The ctrbase parameter is 128
    bits (16 bytes) long.  It is used as the 'nonce' (according to the
    wikipedia description).

    For each value of the counter a 16 byte block is produced. The
    counter is added to the nonce, and the result is encrypted to
    provide a keystream of blocks that are xored with the data to be
    encrypted.

    This class can handle seeking the counter to any particular byte
    position. It automatically translates byte position to block
    number.

    >>> import binascii
    >>> key = b'Fred' + b'x' * 28
    >>> nonce = b'bouncy' + b'\\xff' * 9 + b'\\xfe'
    >>> a = CTRModeAES(key, nonce)
    >>> int(a.getByteNumber())
    0
    >>> s = a.encryptBytes(b'A 33 byte long message for tests.')
    >>> len(s)
    33
    >>> s == binascii.a2b_base64('xJRpIQbTnSgPo6+Ho/oKLoZG+K1QYONCqlK8WKbj99qV')
    True
    >>> int(a.getByteNumber())
    33
    >>> a.setByteNumber(0)
    >>> a.encryptBytes(s) == b'A 33 byte long message for tests.'
    True
    >>> int(a.getByteNumber())
    33
    >>> a.setByteNumber(1)
    >>> a.encryptBytes(s[1:]) == b' 33 byte long message for tests.'
    True
    >>> a.setByteNumber(16)
    >>> a.encryptBytes(s[16:]) == b'essage for tests.'
    True
    >>> a.setByteNumber(19)
    >>> a.encryptBytes(s[19:]) == b'age for tests.'
    True
    >>> a.setByteNumber(32)
    >>> a.encryptBytes(s[32:]) == b'.'
    True
    """

    __slots__ = ('_aesctr', '_buf', '_counter')

    def __init__(self, key=None, ctrbase=None):
        self._aesctr = _AES_CTR()
        self._buf = b''
        if key is not None:
            self.setKey(key, ctrbase)

    def setKey(self, key, ctrbase):
        self._aesctr.setKey(key)
        self._aesctr.setCounterInitial(ctrbase)
        self._counter = 0L
        self._setAESCounter()

    def _setAESCounter(self):
        blocknum = self._counter >> 4
        self._aesctr.counter_upper = (blocknum >> 64) & 0xffffffffffffffffL
        self._aesctr.counter_lower = blocknum & 0xffffffffffffffffL
        bytenum = self._counter & 0x0f
        self._buf = self._aesctr.getBlocks(32)[bytenum:]

    def getByteNumber(self):
        return self._counter

    def setByteNumber(self, ctrval):
        assert ctrval < (1L << 132)
        self._counter = ctrval
        self._setAESCounter()

    def encryptBytes(self, bytes):
        blen = len(bytes)
        if blen <= 0:
            return ''
        buf = self._buf
        if (blen + 16) > len(buf):
            newbytes = 512 + (blen - len(buf))
            buf += self._aesctr.getBlocks(newbytes // 16)
        assert len(buf) >= blen
        code = buf[0:blen]
        self._buf = buf[blen:]
        self._counter += blen
        return ''.join(map(lambda x, y: chr(ord(x) ^ ord(y)), bytes, code))

    def decryptBytes(self, bytes):
        return self.encryptBytes(bytes)
