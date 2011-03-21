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

import rawcrypto.pubkey as _pubkey
from rawcrypto import shad_256 as _shad_256
from rawcrypto import rsapubkey as _rsapubkey
import rawcrypto.pubkey as _pubkey
from .types.longconvert import packcount as _packcount
from .types.longconvert import unpackcount as _unpackcount
from rfc3548 import b2a_base32 as _b2a32
from rfc3548 import a2b_base32 as _a2b32

def serializeRSAPub(pub):
    n = pub.getN()
    return _packcount(len(n)) + n

def deserializeRSAPub(keydata):
    (lenn, keydata) = _unpackcount(keydata)
    if lenn > len(keydata):
        raise ValueError("Bad length string given for deserializing RSA "
                         "public key.")
    return _rsapubkey.PublicKey(keydata[:lenn])

def serializeRSAPriv(priv):
    p = priv.getP()
    q = priv.getQ()
    return ''.join((_packcount(len(p)), p, _packcount(len(q)), q))

def deserializeRSAPriv(keydata):
    (lenp, keydata) = _unpackcount(keydata)
    if lenp >= len(keydata):
        raise ValueError("Bad length string given for deserializing RSA "
                         "private key.")
    p = keydata[:lenp]
    (lenq, keydata) = _unpackcount(keydata[lenp:])
    if lenq > len(keydata):
        raise ValueError("Bad length string given for deserializing RSA "
                         "private key.")
    q = keydata[:lenq]
    return _rsapubkey.PrivateKey(p, q)

_codecs = [(0, _rsapubkey.PublicKey, serializeRSAPub, deserializeRSAPub),
           (2, _rsapubkey.PrivateKey, serializeRSAPriv, deserializeRSAPriv)]

_codecs_by_type = dict((x[1], x) for x in _codecs)

_codecs_by_typeval = dict((x[0], x) for x in _codecs)

def serializeKey(key):
    """serializeKey(AsymmetricKey) -> a string containing a representation
                               of the key."""
    (typeval, junk, serialize, junk) = _codecs_by_type[type(key)]
    return _packcount(typeval) + serialize(key)

def deserializeKey(keydata):
    """deserializeKey(bytestring) -> an AsymmetricKey created from the previously
                          serialized representation."""
    (keytype, keydata) = _unpackcount(keydata)
    (junk, junk, junk, deserialize) = _codecs_by_typeval[keytype]
    return deserialize(keydata)

def asKeyName(obj):
    """asKeyName(obj) -> KeyName(obj) or obj if obj is already a KeyName"""
    if isinstance(obj, KeyName):
        return obj
    else:
        return KeyName(obj)

def a2KeyName(s):
    """a2KeyName(s) -> KeyName - Converts base32 string s into a KeyName."""
    if len(s) != 52:
        # 256 bits / 5 bits per base32 digit = 52 bytes
        raise TypeError('A printable keyname be exactly 52 base32 characters '
                        'long to be converted to a %s' % KeyName)
    else:
        return KeyName(_a2b32(s))

class KeyName(object):
    """KeyName(str) -> a keyname, str must be a 32 byte string.
KeyName(AsymmetricKey) -> The name of the AsymmetricKey passed in."""
    __slots__ = ('_name', '__weakref__')

    def __init__(self, nameorkey):
        super(KeyName, self).__init__()
        if isinstance(nameorkey, KeyName):
            self._name = nameorkey._name
        elif isinstance(nameorkey, str):
            if len(nameorkey) != 32:  # 256 bits / 8 bits per byte = 32 bytes
                raise TypeError('A string must be exactly 32 characters long '
                                'to be converted to a %s' % KeyName)
            else:
                self._name = intern(nameorkey)
        elif isinstance(nameorkey, _pubkey.AsymmetricKey):
            if isinstance(nameorkey, _pubkey.PrivateKey):
                nameorkey = nameorkey.publicKey()
            if not isinstance(nameorkey, _pubkey.PublicKey):
                raise TypeError("Passed in key appears to be neither a %s, "
                                "nor a %s" % (_pubkey.PrivateKey,
                                              _pubkey.PublicKey))
            self._name = intern(_shad_256(serializeKey(nameorkey)).digest())
        else:
            raise TypeError("nameorkey must be a string or %s"
                            % _pubkey.AsymmetricKey)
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
