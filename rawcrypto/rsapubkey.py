# CAKE - Key Addressed Crypto Encapsulation reference protocol implementation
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

__copyright__ = intern(
    """CAKE - Key Addressed Crypto Encapsulation sample protocol implementation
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

__version__ = '$Rev$'[6:-2]
__date__ = '$Date$'[7:-2]
__author__ = '$Author$'[9:-2]
__verinfo__ = {
    'URL': '$URL$',
    'Id': '$Id$'
    }

import pubkey
from pract_crypto import RawRSAPrivate as _RawRSAPrivate
from pract_crypto import RawRSAPublic as _RawRSAPublic
from pract_crypto import PRNG as _PRNG
from longconvert import packcount as _packcount
from longconvert import unpackcount as _unpackcount

class PublicKey(pubkey.PublicKey):
    keytype = 0L
    def __init__(self, n):
        self._rsa = _RawRSAPublic(n)
        usablekeybits = self._rsa.keyBits() - 1
        self.maxmsgdatabits = usablekeybits
        self.maxsigdatabits = usablekeybits
        self.maxencryptbits = usablekeybits
    def _checkSignature(self, msgdata, sigdata):
        return msgdata == self._rsa.decryptSignature(sigdata)
    def _encryptData(self, data):
        return self._rsa.encryptData(data)
    def serialize(self):
        n = self._rsa.getN()
        return _packcount(len(n)) + n
    def deserialize(keydat):
        (lenn, keydat) = _unpackcount(keydat)
        if lenn > len(keydat):
            raise TypeError("Bad length string given for deserialization")
        return PublicKey(keydat[0:lenn])
    deserialize = staticmethod(deserialize)

class PrivateKey(pubkey.PrivateKey):
    keytype = 2L
    def __init__(self, p, q):
        self._rsa = _RawRSAPrivate(p, q)
        usablekeybits = self._rsa.keyBits() - 1
        self.maxmsgdatabits = usablekeybits
        self.maxdecryptbits = usablekeybits
    def serialize(self):
        p = self._rsa.getP()
        q = self._rsa.getQ()
        return ''.join((_packcount(len(p)), p, _packcount(len(q)), q))
    def publicKey(self):
        pubk = self._rsa.newPublic()
        pubk.thisown = 1
        return PublicKey(pubk.getN())
    def _createSignature(self, msgdata):
        return self._rsa.createSignature(msgdata)
    def _decryptData(self, data):
        return self._rsa.decryptData(data)

    def deserialize(keydat):
        (lenp, keydat) = _unpackcount(keydat)
        if lenp >= len(keydat):
            raise TypeError("Bad length string given for deserialization")
        p = keydat[0:lenp]
        (lenq, keydat) = _unpackcount(keydat[lenp:])
        if lenq > len(keydat):
            raise TypeError("Bad length string given for deserialization")
        return PrivateKey(p, keydat[0:lenq])
    deserialize = staticmethod(deserialize)

    def newRandomKey(prng):
        """newRandomKey(rawcrypto.pract_crypto.PRNG) -> rawcrypto.rsapubkey.PrivateKey

Produce a new random private key."""
        if not isinstance(prng, _PRNG):
            raise TypeError("prng must be of type %r" % _PRNG)
        newkey = _RawRSAPrivate.newRandomKey(prng)
        return PrivateKey(newkey.getP(), newkey.getQ())
    newRandomKey = staticmethod(newRandomKey)
