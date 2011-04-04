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

"""This module contains a number of functions and a class for dealing
with key names at a low level in CAKE.  This is mainly because KeyName
is such an important type throughout the system that it's important to
have some kind of standard way of talking about the concept."""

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

from rawcrypto import shad_256 as _shad_256
from rawcrypto.pubkey import AsymmetricKey as _AsymmetricKey
from rawcrypto.pubkey import PrivateKey as _PrivateKey
from rfc3548 import b2a_base32 as _b2a32
from rfc3548 import a2b_base32 as _a2b32
import weakref as _weakref

def a2KeyName(s):
    """a2KeyName(s) -> KeyName - Converts base32 string s into a KeyName.

    >>> a2KeyName('VQXAAFPIUIIN736K6EINLQPYEBX6DSUPFHSVVF3CNEOGVSJDPBJA')
    <cake.keystuff.KeyName VQXAAFPIUIIN736K6EINLQPYEBX6DSUPFHSVVF3CNEOGVSJDPBJA>

    >>> a2KeyName('VQXAAFPIUIIN736K6EINLQPYEBX6DSUPFHSVVF3CNEOGVSJDPBJ')
    Traceback (most recent call last):
        ....
    TypeError: A printable keyname be exactly 52 base32 characters long to be converted to a <class 'cake.keystuff.KeyName'>

    >>> a2KeyName('VQXAAFPIUIIN736K6EINLQPYEBX6DSUPFHSVVF3CNEOGVSJDPBJ@')
    Traceback (most recent call last):
        ....
    TypeError: Non-base32 digit found.
    """
    if len(s) != 52:
        # 256 bits / 5 bits per base32 digit = 52 bytes
        raise TypeError('A printable keyname be exactly 52 base32 characters '
                        'long to be converted to a %s' % KeyName)
    else:
        return KeyName(_a2b32(s))

class KeyName(object):
    """KeyName(str) -> a keyname, str must be a 32 byte string.
    KeyName(AsymmetricKey) -> The name of the AsymmetricKey passed in.

    >>> from cake.types import longconvert as lc
    >>> from rawcrypto import rsapubkey
    >>> from binascii import unhexlify as dehex
    >>> p = int('c97dc2210b1c344d71603aa11b4d0be647bae15984bf6449137e2915f', 16)
    >>> q = int('f4b43ffd4efb8d0656f54dc7811f08310b50d1bc8a2a545aa5081727b', 16)
    >>> k1 = rsapubkey.PrivateKey(lc.packl(p), lc.packl(q))
    >>> p = int('8147ceb1de863786bf76e1cc1882d4ab42699907d30af0c2acbf7271d', 16)
    >>> q = int('ca8aecd556111fa24c20da47b097276c9cef2f3db4f79c53b01db3f69', 16)
    >>> k2 = rsapubkey.PrivateKey(lc.packl(p), lc.packl(q))
    >>> kn = KeyName(k1)
    >>> kn
    <cake.keystuff.KeyName VQXAAFPIUIIN736K6EINLQPYEBX6DSUPFHSVVF3CNEOGVSJDPBJA>
    >>> kn is KeyName(k1)
    True
    >>> KeyName(k1.publicKey())
    <cake.keystuff.KeyName VQXAAFPIUIIN736K6EINLQPYEBX6DSUPFHSVVF3CNEOGVSJDPBJA>
    >>> kn is KeyName(k1.publicKey())
    True
    >>> KeyName(k2)
    <cake.keystuff.KeyName EWMWNJZODDXB3GV3GHILJ2T76ZDVDQPTJSG75ZBLMZ4RYD3ZFXQQ>
    >>> kn is KeyName(k2)
    False
    >>> imkn = KeyName(dehex('9f0b895bf8b775914b1049cb533bc0eaed222974ddd54ac078f8ecafda7d5513'))
    >>> imkn
    <cake.keystuff.KeyName T4FYSW7YW52ZCSYQJHFVGO6A5LWSEKLU3XKUVQDY7DWK7WT5KUJQ>
    >>> _b2a32(dehex('9f0b895bf8b775914b1049cb533bc0eaed222974ddd54ac078f8ecafda7d5513'))
    'T4FYSW7YW52ZCSYQJHFVGO6A5LWSEKLU3XKUVQDY7DWK7WT5KUJQ'
"""

    __slots__ = ('_name', '__weakref__')

    _namecache = _weakref.WeakValueDictionary()

    def __new__(cls, nameorkey):
        if isinstance(nameorkey, KeyName):
            return nameorkey
        elif isinstance(nameorkey, (bytes, _AsymmetricKey)):
            if isinstance(nameorkey, _AsymmetricKey):
                if isinstance(nameorkey, _PrivateKey):
                    nameorkey = nameorkey.publicKey()
                nameorkey = cls._getNameOf(nameorkey)
            newinstance = cls._namecache.get(nameorkey)
            if newinstance is None:
                newinstance = super(KeyName, cls).__new__(cls)
                newinstance._do_init(nameorkey)
                cls._namecache[nameorkey] = newinstance
            return newinstance
        else:
            raise TypeError("nameorkey must be a string or %s"
                            % _AsymmetricKey)
    @classmethod
    def _getNameOf(cls, key):
        try:
            ctx = cls._nullcontext()
            hasher = cls._shad_256()
            ctx['hash'] = hasher
            cls._serializer.serialize(ctx, key)
            return hasher.digest()
        except AttributeError:
            from cake.types.keys import AsymmetricKey as AsymmSerializer
            from cake.types.Serializer import NullContext
            from cake.types.hashing import Hashed
            from rawcrypto.sechashes import shad_256
            cls._nullcontext = NullContext
            cls._shad_256 = shad_256
            cls._serializer = Hashed('hash', AsymmSerializer())
            return cls._getNameOf(key)
    def _do_init(self, nameorkey):
        assert isinstance(nameorkey, bytes) and (len(nameorkey) == 32)
        self._name = nameorkey
    def __getnewargs__(self):
        return (self._name,)
    def __getstate__(self):
        return {'_name': self._name}
    def __setstate__(self, state):
        try:
            self._name
        except AttributeError:
            raise RuntimeError("Trying to unpickle a _KeyName pickled with an old, unsupported protocol %r." % (state,))
    def __repr__(self):
        return '<%s.%s %s>' % \
               (KeyName.__module__, KeyName.__name__, self.printableName())
    def __hash__(self):
        return hash(self._name)
    def __cmp__(self, other):
        return cmp(self._name, other._name)
    def rawName(self):
        """The raw 32 byte string containing a key's name."""
        return self._name
    def printableName(self):
        """The human readable, base32 representation of a key's name."""
        return _b2a32(self._name)
