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

__version__ = {
    'Rev': '$Rev$',
    'Date': '$Date$',
    'Author': '$Author$',
    'URL': '$URL$',
    'Id': '$Id$'
    }

import errors as _errors
import longconvert as _longconvert
import cake.db as _db

class Graphologer(object):
    __copyright__ = __copyright__
    __slots__ = ('_signername', '__weakref__')
    def __init__(self, signername):
        if (not isinstance(signername, str)) or (len(signername) != 32):
            raise TypeError("signername must be a 32 character string!")
        self._signername = signername
    def sign(self, msghash):
        sourcekey = _db.privateKey(self._signername)
        sigrnd = self._randFromHash(msghash, sourcekey.maxmsgdatabits // 8)
        sig = sourcekey.createSignature(sigrnd)
        sigtype = _longconvert.packcount(0)
        return ''.join((sigtype, sig))
    def verifySignature(self, msghash, signature):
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
    from rawcrypto.sechashes import shad_256
    import cake._testkeys as testkeys
    import rfc3548
    msghash = shad_256("Fred Flintstone").digest()
    graphologer = Graphologer(testkeys.pubkeyname)
    sig = graphologer.sign(msghash)
    print rfc3548.b2a_base64(sig)
    assert graphologer.verifySignature(msghash, sig)

if __name__ == '__main__':
    test()
