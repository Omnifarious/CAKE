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

from .Serializer import Serializer as _Serializer
from .Serializer import Count as _Count
from .Serializer import BigUInt as _BigUInt
from .Serializer import CountDelimitedByteString as _CountDelimitedByteString
from .Serializer import CompoundNumbered as _CompoundNumbered
from .Serializer import StringContext as _StringContext
from rawcrypto import rsapubkey as _rsapubkey
from .longconvert import packl as _packl
from .longconvert import unpackl as _unpackl

class RSAPublicKey(_Serializer):
    """Serializer for RSA Public keys (without the initial key-type tag).

    >>> from .Serializer import StringContext
    >>> p = int('c97dc2210b1c344d71603aa11b4d0be647bae15984bf6449137e2915f', 16)
    >>> q = int('f4b43ffd4efb8d0656f54dc7811f08310b50d1bc8a2a545aa5081727b', 16)
    >>> privkey = _rsapubkey.PrivateKey(_packl(p), _packl(q))
    >>> pubkey = privkey.publicKey()
    >>> ctx = StringContext()
    >>> serializer = RSAPublicKey()
    >>> serializer.serialize(ctx, pubkey)
    >>> ctx.getvalue()[1:] == pubkey.getN() # Making sure the private bits\
                                            # didn't get in somehow.
    True
    >>> ctx.reset_string(ctx.getvalue())
    >>> newkey = serializer.deserialize(ctx)
    >>> len(ctx.read_remaining())
    0
    >>> newkey.getN() == pubkey.getN()
    True
    """
    def __init__(self):
        self._subserializer = _BigUInt()

    def serialize(self, context, val):
        if not isinstance(val, _rsapubkey.PublicKey):
            raise TypeError("val must be an RSA public key.")
        val = _unpackl(val.getN())
        self._subserializer.serialize(context, val)

    def deserialize(self, context):
        val = self._subserializer.deserialize(context)
        return _rsapubkey.PublicKey(_packl(val))

class RSAPrivateKey(_Serializer):
    """Serializer for RSA Public keys (without the initial key-type tag).

    >>> from .Serializer import StringContext
    >>> p = int('c97dc2210b1c344d71603aa11b4d0be647bae15984bf6449137e2915f', 16)
    >>> q = int('f4b43ffd4efb8d0656f54dc7811f08310b50d1bc8a2a545aa5081727b', 16)
    >>> privkey = _rsapubkey.PrivateKey(_packl(p), _packl(q))
    >>> ctx = StringContext()
    >>> serializer = RSAPrivateKey()
    >>> serializer.serialize(ctx, privkey)
    >>> ctx.reset_string(ctx.getvalue())
    >>> newkey = serializer.deserialize(ctx)
    >>> len(ctx.read_remaining())
    0
    >>> newkey.getP() == privkey.getP()
    True
    >>> newkey.getQ() == privkey.getQ()
    True
    """
    def __init__(self):
        self._subserializer = _CompoundNumbered(_BigUInt(), _BigUInt())

    def serialize(self, context, val):
        if not isinstance(val, _rsapubkey.PrivateKey):
            raise TypeError("val must be an RSA private key.")
        p = _unpackl(val.getP())
        q = _unpackl(val.getQ())
        self._subserializer.serialize(context, (p, q))

    def deserialize(self, context):
        (p, q) = self._subserializer.deserialize(context)
        return _rsapubkey.PrivateKey(_packl(p), _packl(q))

class AsymmetricKey(_Serializer):
    """Serialize or deserialize any sort of asymmetric key and prefix
    the key with a type tag so we know which sort of key it is.

    Only RSA public and private keys are handled at this time. New
    keys can be added by patching the typemap class data member."""

    typemap = {
        0: RSAPublicKey(),
        2: RSAPrivateKey(),
        _rsapubkey.PublicKey: (0, RSAPublicKey()),
        _rsapubkey.PrivateKey: (2, RSAPrivateKey())
        }
    def __init__(self):
        super(AsymmetricKey, self).__init__()
        self._count = _Count()

    def serialize(self, context, val):
        key_metadata = self.typemap.get(type(val), None)
        if (key_metadata is None) or isinstance(key_metadata, _Serializer):
            raise TypeError('val must be one of these types %r' % (
                    tuple(x[0] for x in self.typemap.iteritems() \
                              if not isinstance(x[1], _Serializer))
                    ))
        self._count.serialize(context, key_metadata[0])
        key_metadata[1].serialize(context, val)

    def deserialize(self, context):
        key_typenum = int(self._count.deserialize(context))
        if key_typenum not in self.typemap:
            raise ParseError("Unknown key type %u" % (key_typenum,))
        return self.typemap[key_typenum].deserialize(context)

_keyserialzier = AsymmetricKey()

def key_as_bytes(key):
    """Simply converts a key to a garbled bunch of bytes that can be
    converted back into the exact same key."""
    ctx = _StringContext()
    serializer = _keyserialzier
    serializer.serialize(ctx, key)
    return ctx.getvalue()

def bytes_as_key(bstr):
    """Convert a garbled bunch of bytes created by key_as_bytes or
    serializing a key with the AsymmetricKey serializer back into a
    key."""
    ctx = _StringContext(bstr)
    serializer = _keyserialzier
    return serializer.deserialize(ctx)
