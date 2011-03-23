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

__doc__ = """
This module implements various cryptographic primitives that need to
have a significant part written in C or C++ for speed reasons.

It is called rawcrypto because the access is relatively 'raw'. For
example, there is an implementation of RSA public key algorithm in
here. Most libraries wrap this algorithm in a lot of other code
because it is very easy to use in ways that are extremely insecure and
will reveal your private key.

This library does not wrap it at all. It is the responsibility of the
person using the algorithm to know its limitations and foibles and
work around them appropriately.

Algorithms implemented here include RSA, AES, the Fortuna random
number generator described by Bruce Schneier and Neils Ferguson in
Practical (not Applied) Cryptography. Also there is an implementation
of AES CTR mode in here as well.

There used to be implementations of the SHA2 family of hash functions,
but since Python now includes these in the hashlib module, I've
removed them. But I have kept wrappers that implement 'd' versions of
various hash functions that defend against length extension attacks by
feeding the output of the hash function back into itself as a final
step in computing the hash.
"""

from .pubkey import PublicKey
from .pubkey import PrivateKey
from .rsapubkey import PublicKey as RSAPublicKey
from .rsapubkey import PrivateKey as RSAPrivateKey
from . import sechashes
from .CTRMode import CTRModeAES
from . import devrandom
from .Fortuna import Fortuna
prng = Fortuna(devrandom)
prng.seed(devrandom.getSeed(32))
del devrandom

def importhashes(moddict):
    moddict.update(sechashes.hashdict)

importhashes(importhashes.func_globals)
del importhashes
