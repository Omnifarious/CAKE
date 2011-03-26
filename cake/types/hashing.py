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

from .Serializer import Context as _Context
from .Serializer import StringContext as _StringContext
from .Serializer import Serializer as _Serializer
from .Serializer import FixedLengthByteString as _FixedLengthByteString
from .errors import ParseError as _ParseError
from hmac import HMAC as _HMAC

class DelayedKeyHMAC(object):
    """This computes an HMAC according to the algorithm in the
    standard python HMAC module. But it doesn't require the key to be
    immediately known. It will buffer up data until the key is known.

    >>> from hashlib import sha256 as sha2_256
    >>> from binascii import hexlify
    >>> hasher = DelayedKeyHMAC(sha2_256)
    >>> hasher.update(b'Fred')
    >>> hexlify(hasher.digest())
    Traceback (most recent call last):
        ...
    RuntimeError: The digest was asked for, but the key has not been set
    >>> hasher.set_key(b'Secret')
    >>> mac = hexlify(hasher.digest())
    >>> mac == b'0c40961c6b8576c1a27de6eb9782e8820d009f3d1c104b608682fc022c704808'
    True
    >>> hasher = DelayedKeyHMAC(sha2_256, key=b'Secret')
    >>> hasher.update(b'Fred')
    >>> mac == hexlify(hasher.digest())
    True
    >>> hasher.set_key(b'A different secret')
    Traceback (most recent call last):
        ...
    RuntimeError: Rekeying an already running MAC is not allowed.
    """
    def __init__(self, hash_algorithm, key=None):
        super(DelayedKeyHMAC, self).__init__()
        self._hash_algorithm = hash_algorithm
        if key is None:
            self._hashedstuff = []
        else:
            self._hashedstuff = _HMAC(key, digestmod=hash_algorithm)

    def update(self, data):
        if not isinstance(data, bytes):
            raise TypeError("I only hash bytes")
        if isinstance(self._hashedstuff, _HMAC):
            self._hashedstuff.update(data)
        else:
            self._hashedstuff.append(data)

    def digest(self):
        if not isinstance(self._hashedstuff, _HMAC):
            raise RuntimeError("The digest was asked for, but the key has not "
                               "been set")
        return self._hashedstuff.digest()

    def set_key(self, key):
        if isinstance(self._hashedstuff, _HMAC):
            raise RuntimeError("Rekeying an already running MAC is "
                               "not allowed.")
        mac = _HMAC(key,
                    msg=b''.join(self._hashedstuff),
                    digestmod=self._hash_algorithm)
        self._hashedstuff = mac

class HashContext(_Context):
    """This context is meant to wrap another context and feed all data
    going through it into a hash function that's stored in the parent
    context dictionary under the key mac_name.

    It allows a tuple dictionary keys to be passed in as the mac_name
    argument instead of just a single key, and if this is the case,
    each of the hashes associated with a key in the tuple are updated.

    >>> from hashlib import sha256 as sha2_256
    >>> from binascii import hexlify
    >>> testctx = _StringContext()
    >>> testctx['msg_mac'] = DelayedKeyHMAC(sha2_256, key=b'Secret')
    >>> macctx = HashContext(testctx, 'msg_mac')
    >>> macctx.write(b'Fred')
    >>> mac = hexlify(testctx['msg_mac'].digest())
    >>> mac == b'0c40961c6b8576c1a27de6eb9782e8820d009f3d1c104b608682fc022c704808'
    True
    >>> testctx = _StringContext(b'Fred') # Get brand new ones.
    >>> testctx['msg_mac'] = DelayedKeyHMAC(sha2_256, key=b'Secret')
    >>> testctx['msg_mac2'] = DelayedKeyHMAC(sha2_256, key=b'Secret2')
    >>> macctx = HashContext(testctx, ('msg_mac', 'msg_mac2'))
    >>> macctx.read(4) == b'Fred'
    True
    >>> hexlify(testctx['msg_mac'].digest()) == mac
    True
    >>> mac2 = hexlify(testctx['msg_mac2'].digest())
    >>> mac2 != mac
    True
    >>> mac2 == b'ab9e7270808a480cfdf2e19fe0ea6b55b4455998d5e44bf081cf453b9b38f6b1'
    True
    """
    def __init__(self, parentctx, mac_name):
        super(HashContext, self).__init__()
        self.update(parentctx) # Copy in dictionary
        if not isinstance(mac_name, tuple):
            mac_name = (mac_name,)
        for m in mac_name:
            del self[m] # Remove key from self because it's 'in use'.
        self._parentctx = parentctx # The name self._parentctx is special.
        self._hasher = tuple(parentctx[m] for m in mac_name)

    def read(self, size):
        buf = self._parentctx.read(size)
        for hasher in self._hasher:
            hasher.update(buf)
        return buf

    def write(self, buf):
        self._parentctx.write(buf)
        for hasher in self._hasher:
            hasher.update(buf)

class Hashed(_Serializer):
    """This conforms to the Serializer interface, but is more of a
    decorator than a type in its own right.  It makes sure that
    whatever raw data is generated by serialization or read in order
    to be deserialized is also passed to a hash function of some kind.

    It does this by wrapping the context in a HashContext before
    passing it to the wrapped field.

    It allows a tuple dictionary keys to be passed as the first
    argument instead of just a single key, and if this is the case,
    each of the hashes associated with a key in the tuple are updated.

    >>> from hashlib import sha256 as sha2_256
    >>> from binascii import hexlify
    >>> from .Serializer import CountDelimitedByteString
    >>> testctx = _StringContext()
    >>> testctx['msg_mac'] = DelayedKeyHMAC(sha2_256, key=b'Secret')
    >>> testtype = Hashed('msg_mac', CountDelimitedByteString())
    >>> testtype.serialize(testctx, b'Fred')
    >>> serialized_data = testctx.getvalue()
    >>> mac = hexlify(testctx['msg_mac'].digest())
    >>> mac == b'39690fc8adee0f43774b19d5bb9039c241cbf0aa6088861c891878665717b41c'
    True
    >>> testctx = _StringContext(serialized_data) # Start with brand new ones.
    >>> testctx['msg_mac'] = DelayedKeyHMAC(sha2_256, key=b'Secret')
    >>> testctx['msg_mac2'] = DelayedKeyHMAC(sha2_256, key=b'Secret2')
    >>> testtype = Hashed(('msg_mac', 'msg_mac2'), CountDelimitedByteString())
    >>> testtype.deserialize(testctx) == b'Fred'
    True
    >>> hexlify(testctx['msg_mac'].digest()) == mac
    True
    >>> mac2 = hexlify(testctx['msg_mac2'].digest())
    >>> mac2 != mac
    True
    >>> mac2 == b'6f4ab7a3038672944eb678d9a33295d825658f016494443374bd175ccc430e95'
    True
    """
    def __init__(self, hash_name, field):
        super(Hashed, self).__init__()
        self._field = field
        self._hash_name = hash_name

    def serialize(self, context, val):
        self._field.serialize(HashContext(context, self._hash_name), val)

    def deserialize(self, context):
        return self._field.deserialize(HashContext(context, self._hash_name))

class MACVerifyError(_ParseError):
    """The parse failed because a MAC failed to verify."""

class MACVerifier(_FixedLengthByteString):
    """This is a field that verifies a MAC.  It expects None for the
    value, and returns None when deserialized.  On serialization, the
    MAC is computed (which means the key must have been set) and on
    deserialization, the MAC is also computed and verified to
    match. A ParseError exception is thrown if it doesn't match.

    >>> from hashlib import sha256 as sha2_256
    >>> from binascii import hexlify
    >>> from .Serializer import CountDelimitedByteString, CompoundNumbered
    >>> testctx = _StringContext()
    >>> testtype = CompoundNumbered(\
                       Hashed('msg_mac', CountDelimitedByteString()),\
                       MACVerifier('msg_mac', 16))
    >>> testctx['msg_mac'] = DelayedKeyHMAC(sha2_256, key=b'Secret')
    >>> testtype.serialize(testctx, (b'Fred', None))
    >>> serialized_data = testctx.getvalue()
    >>> mac = hexlify(serialized_data[-16:])
    >>> mac == b'39690fc8adee0f43774b19d5bb9039c2'
    True
    >>> testctx = _StringContext(serialized_data) # Start with brand new ones.
    >>> testctx['msg_mac'] = DelayedKeyHMAC(sha2_256, key=b'Secret')
    >>> testtype.deserialize(testctx) == (b'Fred', None)
    True
    >>> # Fiddle bytes in message to make MAC verification fail
    >>> serialized_data = serialized_data[0] + b'G' + serialized_data[2:]
    >>> testctx = _StringContext(serialized_data) # Start with brand new ones.
    >>> testctx['msg_mac'] = DelayedKeyHMAC(sha2_256, key=b'Secret')
    >>> testtype.deserialize(testctx) == (b'Fred', None)
    Traceback (most recent call last):
        ...
    MACVerifyError: computed MAC does not match MAC in message
    """
    def __init__(self, mac_name, size):
        super(MACVerifier, self).__init__(size)
        self._mac_name = mac_name

    def serialize(self, context, val):
        if val is not None:
            raise ValueError("MACVerifier.serialize requires that val be None")
        length = self._length
        val = context[self._mac_name].digest()[:length]
        if len(val) < length:
            raise RuntimeError("A MAC was chosen that produces less than "
                               "%u bytes." % (length,))
        super(MACVerifier, self).serialize(context, val)

    def deserialize(self, context):
        length = self._length
        val = context[self._mac_name].digest()[:length]
        if len(val) < length:
            raise RuntimeError("A MAC was chosen that produces less than "
                               "%u bytes." % (length,))
        if val != super(MACVerifier, self).deserialize(context):
            raise MACVerifyError("computed MAC does not match MAC in message")
        return None
