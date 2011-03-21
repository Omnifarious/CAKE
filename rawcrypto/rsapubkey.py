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

from . import pubkey
from .pract_crypto import RawRSAPrivate as _RawRSAPrivate
from .pract_crypto import RawRSAPublic as _RawRSAPublic
from .pract_crypto import PRNG as _PRNG

class PublicKey(pubkey.PublicKey):
    def __init__(self, n):
        super(PublicKey, self).__init__()
        self._rsa = _RawRSAPublic(n)
        usablekeybits = self._rsa.keybits - 1
        self.maxmsgdatabits = usablekeybits
        self.maxsigdatabits = usablekeybits
        self.maxencryptbits = usablekeybits
    def _checkSignature(self, msgdata, sigdata):
        return msgdata == self._rsa.decryptSignature(sigdata)
    def _encryptData(self, data):
        return self._rsa.encryptData(data)
    def getN(self):
        return self._rsa.n

class PrivateKey(pubkey.PrivateKey):
    def __init__(self, p, q):
        self._rsa = _RawRSAPrivate(p, q)
        usablekeybits = self._rsa.keybits - 1
        self.maxmsgdatabits = usablekeybits
        self.maxdecryptbits = usablekeybits
    def getP(self):
        return self._rsa.p
    def getQ(self):
        return self._rsa.q
    def publicKey(self):
        return PublicKey(self._rsa.newPublic().n)
    def _createSignature(self, msgdata):
        return self._rsa.createSignature(msgdata)
    def _decryptData(self, data):
        return self._rsa.decryptData(data)
    def newRandomKey(prng):
        """newRandomKey(rawcrypto.pract_crypto.PRNG) -> rawcrypto.rsapubkey.PrivateKey

Produce a new random private key."""
        if not isinstance(prng, _PRNG):
            raise TypeError("prng must be of type %r" % _PRNG)
        newkey = _RawRSAPrivate.newRandomKey(prng)
        return PrivateKey(newkey.p, newkey.q)
    newRandomKey = staticmethod(newRandomKey)
