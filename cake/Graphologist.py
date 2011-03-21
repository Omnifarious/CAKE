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

from . import errors as _errors
from .types import longconvert as _longconvert
from . import db as _db
from .keystuff import asKeyName as _asKeyName

class Graphologist(object):
    """This class creates and verifies signatures of 256-bit values (hashes)
that use the following algorithm:

Provide the 256 bit value as the seed to a deterministic, secure
random number generator.  In this case, we use Fortuna with its
ability to re-seed from entropy turned off.

Generate n random bits with this generator, where n is the maximum
number of bits the public key can decrypt.  Call these bits 'msgbits'.

Decrypt the signature with the public key.  Call these bits 'sigbits'.

Verify that sigbits == msgbits."""
    __copyright__ = __copyright__
    __slots__ = ('_signername', '__weakref__')
    def __init__(self, signername):
        """Graphologist(signername) -> Graphologist

This creates a Graphologist that will verify signatures signed by the
keyname given in signername.  The keyname should be convertible to a
cake.keystuff.KeyName. """
        self._signername = _asKeyName(signername)
    def sign(self, msghash):
        """sign(msghash) -> valid signature by signername of msghash

The private key for signername needs to be in the CAKE databse."""
        sourcekey = _db.privateKey(self._signername)
        sigrnd = self._randFromHash(msghash, sourcekey.maxmsgdatabits // 8)
        sig = sourcekey.createSignature(sigrnd)
        sigtype = _longconvert.packcount(0)
        return ''.join((sigtype, sig))
    def verifySignature(self, msghash, signature):
        """verifySignature(msghash, signature) -> bool

Verifies that signature is a valid signature of msghash by keyname.
The public key for signername needs to be in the CAKE database."""
        sourcekey = _db.publicKey(self._signername)
        (sigtype, newoff) = _longconvert.unpackcount_off(signature)
        if sigtype != 0:
            raise _errors.CryptographyError("I only know how to handle type "\
                                            "0 signatures, not type %d!" %\
                                            sigtype)
        sigdata = signature[newoff:]
        msgrnd = self._randFromHash(msghash, sourcekey.maxmsgdatabits // 8)
        return  sourcekey.checkSignature(msgrnd, sigdata)
    def _randFromHash(self, msghash, randbits):
        from rawcrypto.Fortuna import Fortuna
        prng = Fortuna()
        prng.seed(msghash)
        return prng.getRandomOctets(randbits)

def test():
    from rawcrypto import shad_256
    import cake._testkeys as testkeys
    msghash = shad_256("Fred Flintstone").digest()
    graphologist = Graphologist(testkeys.pubkeyname)
    sig = graphologist.sign(msghash)
    assert graphologist.verifySignature(msghash, sig)
    return 0

if __name__ == '__main__':
    raise SystemExit(test())
