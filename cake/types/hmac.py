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
from .Serializer import Serializer as _Serializer
from .Serializer import FixedLengthByteString as _FixedLengthByteString
from .errors import ParseError as _ParseError
from hmac import HMAC as _HMAC
# For doctests
try:
    from StringIO import StringIO as _asfile
except ImportError as e:
    from io import BytesIO as _asfile

class HMAC_Wart(object):
    """A Wart is a class that attaches itself to a context to provide
    information used by specialized Serializer objects.

    In this case the wart holds the information necessary to compute
    and verify HMACs over a subset of message fields.

    >>> from hashlib import sha256 as sha2_256
    >>> from binascii import hexlify
    >>> testctx = _asfile()
    >>> hasher = HMAC_Wart(sha2_256, testctx)
    >>> hasher.add_to_hash(b'Fred')
    >>> hexlify(hasher.compute_mac())
    Traceback (most recent call last):
        ...
    RuntimeError: The digest was asked for, but the key has not been set
    >>> hasher.set_key(b'Secret')
    >>> mac = hexlify(hasher.compute_mac())
    >>> mac == b'0c40961c6b8576c1a27de6eb9782e8820d009f3d1c104b608682fc022c704808'
    True
    >>> hasher = HMAC_Wart(sha2_256, testctx, key=b'Secret')
    >>> hasher.add_to_hash(b'Fred')
    >>> mac == hexlify(hasher.compute_mac())
    True
    >>> hasher.set_key(b'A different secret')
    Traceback (most recent call last):
        ...
    RuntimeError: Rekeying an already running MAC is not allowed.
    """
    def __init__(self, hash_algorithm, context, key=None):
        super(HMAC_Wart, self).__init__()
        self._hash_algorithm = hash_algorithm
        context._mac_wart = self
        if key is None:
            self._hashedstuff = []
        else:
            self._hashedstuff = _HMAC(key, digestmod=hash_algorithm)

    def add_to_hash(self, data):
        if not isinstance(data, bytes):
            raise TypeError("I only hash bytes")
        if isinstance(self._hashedstuff, _HMAC):
            self._hashedstuff.update(data)
        else:
            self._hashedstuff.append(data)

    def compute_mac(self):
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

class MAC_Context(_Context):
    """This context is meant to wrap another context and feed all data
    going through it into the mac computer that's in the _mac_wart
    attribute of the parent context.

    >>> from hashlib import sha256 as sha2_256
    >>> from binascii import hexlify
    >>> testctx = _asfile()
    >>> hasher = HMAC_Wart(sha2_256, testctx, key=b'Secret')
    >>> macctx = MAC_Context(testctx)
    >>> macctx.write(b'Fred')
    >>> mac = hexlify(hasher.compute_mac())
    >>> mac == b'0c40961c6b8576c1a27de6eb9782e8820d009f3d1c104b608682fc022c704808'
    True
    >>> testctx = _asfile(b'Fred') # Get brand new ones.
    >>> hasher = HMAC_Wart(sha2_256, testctx, key=b'Secret')
    >>> macctx = MAC_Context(testctx)
    >>> macctx.read(4) == b'Fred'
    True
    >>> hexlify(hasher.compute_mac()) == mac
    True
    """
    def __init__(self, parentctx):
        super(MAC_Context, self).__init__()
        parentctx._mac_wart # Just generate an exception if it isn't there.
        self._parentctx = parentctx

    def read(self, size):
        parentctx = self._parentctx
        buf = parentctx.read(size)
        parentctx._mac_wart.add_to_hash(buf)
        return buf

    def write(self, buf):
        parentctx = self._parentctx
        parentctx.write(buf)
        parentctx._mac_wart.add_to_hash(buf)

class MACed(_Serializer):
    """This conforms to the Serializer interface, but is more of a
    decorator than a type in its own right.  It makes sure that
    whatever raw data is generated by serialization or used by
    deserialization passes through a filter.

    In this case the filter simply duplicates the data and computes a
    MAC for it. It does this by wrapping the context in a MAC_Context
    before passing it to the wrapped field.

    >>> from hashlib import sha256 as sha2_256
    >>> from binascii import hexlify
    >>> from .Serializer import CountDelimitedByteString
    >>> testctx = _asfile()
    >>> testtype = MACed(CountDelimitedByteString())
    >>> hasher = HMAC_Wart(sha2_256, testctx, key=b'Secret')
    >>> testtype.serialize(testctx, b'Fred')
    >>> serialized_data = testctx.getvalue()
    >>> mac = hexlify(hasher.compute_mac())
    >>> mac == b'39690fc8adee0f43774b19d5bb9039c241cbf0aa6088861c891878665717b41c'
    True
    >>> testctx = _asfile(serialized_data) # Start with brand new ones.
    >>> hasher = HMAC_Wart(sha2_256, testctx, key=b'Secret')
    >>> testtype.deserialize(testctx) == b'Fred'
    True
    >>> hexlify(hasher.compute_mac()) == mac
    True
    """
    def __init__(self, field):
        super(MACed, self).__init__()
        self._field = field

    def serialize(self, context, val):
        self._field.serialize(MAC_Context(context), val)

    def deserialize(self, context):
        return self._field.deserialize(MAC_Context(context))

class MACVerifier(_FixedLengthByteString):
    """This is a field that verifies a MAC.  It expects None for the
    value, and returns None when deserialized.  On serialization, the
    MAC is computed (which means the key must have been set) and on
    deserialization, the MAC is also computed and verified to
    match. A ParseError exception is thrown if it doesn't match.

    >>> from hashlib import sha256 as sha2_256
    >>> from binascii import hexlify
    >>> from .Serializer import CountDelimitedByteString, CompoundNumbered
    >>> testctx = _asfile()
    >>> testtype = CompoundNumbered(MACed(CountDelimitedByteString()),\
                                    MACVerifier(16))
    >>> hasher = HMAC_Wart(sha2_256, testctx, key=b'Secret')
    >>> testtype.serialize(testctx, (b'Fred', None))
    >>> serialized_data = testctx.getvalue()
    >>> mac = hexlify(serialized_data[-16:])
    >>> mac == b'39690fc8adee0f43774b19d5bb9039c2'
    True
    >>> testctx = _asfile(serialized_data) # Start with brand new ones.
    >>> hasher = HMAC_Wart(sha2_256, testctx, key=b'Secret')
    >>> testtype.deserialize(testctx) == (b'Fred', None)
    True
    >>> # Fiddle bytes in message to make MAC verification fail
    >>> serialized_data = serialized_data[0] + b'G' + serialized_data[2:]
    >>> testctx = _asfile(serialized_data) # Start with brand new ones.
    >>> hasher = HMAC_Wart(sha2_256, testctx, key=b'Secret')
    >>> testtype.deserialize(testctx) == (b'Fred', None)
    Traceback (most recent call last):
        ...
    ParseError: computed MAC does not match MAC in message
    """
    def __init__(self, size):
        super(MACVerifier, self).__init__(size)

    def serialize(self, context, val):
        if val is not None:
            raise ValueError("MACVerifier.serialize requires that val be None")
        length = self._length
        val = context._mac_wart.compute_mac()[:length]
        if len(val) < length:
            raise RuntimeError("A MAC was chosen that produces less than "
                               "%u bytes." % (length,))
        super(MACVerifier, self).serialize(context, val)

    def deserialize(self, context):
        length = self._length
        val = context._mac_wart.compute_mac()[:length]
        if len(val) < length:
            raise RuntimeError("A MAC was chosen that produces less than "
                               "%u bytes." % (length,))
        if val != super(MACVerifier, self).deserialize(context):
            raise _ParseError("computed MAC does not match MAC in message")
        return None
