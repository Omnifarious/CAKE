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

import cake.db as _db

class EncryptionHeader(object):
    __copyright__ = __copyright__
    __slots__ = ('_enckey', '_enchmackey', '_dechmackey', '_encryptor',
                 '__weakref__')
    def __init__(self, destname, *args):
        if (not isinstance(destname, str)) or (len(destname) != 32):
            raise TypeError('destname must be a 32 character key name')
        if len(args) == 0:
            self._init_make(destname)
        elif len(args) == 2:
            self._init_decode(destname, args[0], args[1])
        else:
            raise TypeError('__init__ takes 2 arguments (self, destname) or 4 arguments (self, destname, enckey, enchmac) and (%d were given)' % (2 + len(args)))

    def _init_make(self, destname):
        from rawcrypto import prng
        from rawcrypto import CTRModeAES
        from rawcrypto import shad_256
        from rawcrypto import shad_384
        destkey = _db.publicKey(destname)
        keybits = destkey.maxencryptbits
        if (keybits % 8) != 0:
            randbytes = prng.getRandomOctets(keybits // 8 + 1)
            firstc = chr(ord(randbytes[0]) & (0xff >> (8 - keybits % 8)))
            if firstc != randbytes[0]:
                randbytes = firstc + randbytes[1:]
        else:
            randbytes = prng.getRandomOctets(keybits // 8)
        randbytes = randbytes.lstrip('\0')  # Strip leading 0s.
        keypieces = shad_384(randbytes).digest()
        self._enckey = destkey.encryptData(randbytes)
        self._encryptor = CTRModeAES(keypieces[0:32], keypieces[32:])
        hmacbytes = prng.getRandomOctets(64)
        self._dechmackey = shad_256(hmacbytes).digest()
        assert len(self._dechmackey) == 32
        self._enchmackey = self._encryptor.encryptBytes(hmacbytes)
        assert len(self._enchmackey) == 64

    def _init_decode(self, destname, enckey, enchmac):
        if not isinstance(enckey, str):
            raise TypeError("enckey must be a string, and enchmac must be a 64 bytes string")
        if (not isinstance(enchmac, str)) or (len(enchmac) != 64):
            raise TypeError("enckey must be a string, and enchmac must be a 64 bytes string")
        from rawcrypto import CTRModeAES
        from rawcrypto import shad_256
        from rawcrypto import shad_384
        destkey = _db.privateKey(destname)
        self._enckey = enckey
        self._enchmackey = enchmac
        randbytes = destkey.decryptData(enckey)
        keypieces = shad_384(randbytes).digest()
        self._encryptor = CTRModeAES(keypieces[0:32], keypieces[32:])
        hmacbytes = self._encryptor.decryptBytes(enchmac)
        self._dechmackey = shad_256(hmacbytes).digest()

    enckey = property(lambda x: x._enckey, None, None,
                      "The raw data for the encrypted symmetric key.")
    encrypted_hmackey = property(lambda x: x._enchmackey, None, None,
                                 "The raw data found in a message for the "
                                 "HMAC key encrypted with the symmetric\n"
                                 "key from enckey.")
    decrypted_hmackey = property(lambda x: x._dechmackey, None, None,
                       "The unencrypted key to use for HMACs.")
    encryptor = property(lambda x: x._encryptor, None, None,
                         "An object that will encrypt or decrypt a stream of bytes for you.")
    decryptor = encryptor

def test():
    import cake._testkeys as testkeys
    enchdr = EncryptionHeader(testkeys.pubkeyname)
    hmackey = enchdr.decrypted_hmackey
    enckey = enchdr.enckey
    enchmackey = enchdr.encrypted_hmackey
    fred = enchdr.encryptor.encryptBytes('Fred Flintstone')
    enchdr2 = EncryptionHeader(testkeys.privkeyname, enckey, enchmackey)
    assert enchdr2.decryptor.decryptBytes(fred) == 'Fred Flintstone'
    assert enchdr2.decrypted_hmackey == hmackey
    return 0

if __name__ == "__main__":
    raise SystemExit(test())
