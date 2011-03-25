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

from rawcrypto.CTRMode import CTRModeAES as _CTRModeAES
from .Serializer import Serializer as _Serializer
from .Serializer import CountDelimitedByteString as _CountDelimitedByteString
from .errors import ParseError as _ParseError

class SignatureVerifyError(_ParseError):
    """The parse failed because a signature failed to verify."""

class SignatureVerifier(_Serializer):
    """This is a field that produces and verifies a digital signature.
    It expects None for the value, and returns None when deserialized.

    On serialization, a hash is computed, and then that hash is run
    through a digital signature algorithm using a private key. The
    resulting data is then serialized into the message.

    On deserialization, the hash is computed, and then the signature
    data is deserialized from the message. A public key is used to run
    the signature algorithm in reverse to see if it matches the hash
    computer from the message.

    The idea for how this works is taken from Practical Cryptography,
    a book be Bruce Scheier and Neils Ferguson:
    http://www.schneier.com/book-practical.html

    >>> from .Serializer import StringContext, CompoundNumbered, SmallInt
    >>> from .Serializer import CountDelimitedByteString
    >>> from .Serializer import KeyName as KeyNameSer
    >>> from .hashing import Hashed
    >>> from ..keystuff import KeyName
    >>> import rawcrypto.rsapubkey as rsapubkey
    >>> from rawcrypto.sechashes import shad_384
    >>> from .longconvert import packl

    >>> p = int('c97dc2210b1c344d71603aa11b4d0be647bae15984bf6449137e2915f', 16)
    >>> q = int('f4b43ffd4efb8d0656f54dc7811f08310b50d1bc8a2a545aa5081727b', 16)
    >>> privkey = rsapubkey.PrivateKey(packl(p), packl(q))
    >>> msgbody = CompoundNumbered(Hashed('sig_hash', KeyNameSer()),\
                                   Hashed('sig_hash', CountDelimitedByteString()),\
                                   Hashed('sig_hash', SmallInt(64, False)),\
                                   SignatureVerifier('sig_hash', 'sig_key'))
    >>> ctx = StringContext()
    >>> ctx['sig_hash'] = shad_384()
    >>> ctx['sig_key'] = privkey
    >>> msgbody.serialize(ctx, (KeyName(privkey).rawName(),\
                                b'A small message to pad things.',\
                                18445260386212385003,\
                                None))
    >>> msgdata = ctx.getvalue()
    >>> msgdata[33:63] == b'A small message to pad things.'
    True
    >>> ctx = StringContext(msgdata)
    >>> ctx['sig_hash'] = shad_384()
    >>> ctx['sig_key'] = privkey.publicKey()
    >>> fields = msgbody.deserialize(ctx)
    >>> fields == (KeyName(privkey).rawName(),\
                   b'A small message to pad things.', 18445260386212385003,\
                   None)
    True
    >>> ctx = StringContext(msgdata[:41] + 'e' + msgdata[42:])
    >>> ctx['sig_hash'] = shad_384()
    >>> ctx['sig_key'] = privkey.publicKey()
    >>> fields = msgbody.deserialize(ctx)
    Traceback (most recent call last):
        ...
    SignatureVerifyError: The message signature failed to verify.
    """

    def __init__(self, sig_hash_name, sig_key_name):
        self._subserializer = _CountDelimitedByteString()
        self._sig_hash_name = sig_hash_name
        self._sig_key_name = sig_key_name

    def serialize(self, ctx, val):
        if val is not None:
            raise ValueError("SignatureVerifier.serialize requires that val be None")
        key = ctx[self._sig_key_name]
        sigdata = self._genSigData(ctx, key)
        return self._subserializer.serialize(ctx, key.createSignature(sigdata))

    def deserialize(self, ctx):
        key = ctx[self._sig_key_name]
        msgdata = self._genSigData(ctx, key)
        sigdata = self._subserializer.deserialize(ctx)
        if not key.checkSignature(msgdata, sigdata):
            raise SignatureVerifyError("The message signature failed to verify.")
        return None

    def _genSigData(self, ctx, key):
        # This is the heart of it.  A hash function generates enough bits to
        # be used as the key and the nonce for AES in CTR mode. Then enough 0
        # bytes are 'encrypted' to make up enough bits for the signature.
        hasher = ctx[self._sig_hash_name]
        rawdata = hasher.digest()
        if len(rawdata) != 48:
            raise ValueError("The hasher in %s of the context must produce exactly 48 bytes." % (self._sig_hash_name,))
        bitgen = _CTRModeAES(rawdata[:32], rawdata[16:])
        return bitgen.encryptBytes(b'\0' * (key.maxmsgdatabits // 8))
