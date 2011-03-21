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

"""This module creates a very small (the smallest one that will work) RSA test
key for use in various unit tests.  This key may also be used to encrypt
messages to people who have a known topological address (see
http://www.cakem.net/mywiki/TopologicalAddress) but no known CAKE address.

Importing this module will have the result of inserting the key into
the cake.db cache so that functions relying on looking a key up in
cake.db will work.

Here are the names exported by this module:

privkeyname - A KeyName
privkey     - The actual RSA private key.
pubkeyname  - A KeyName, equal to privkeyname.
pubkey      - The actual RSA public key.
"""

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

from . import db as _db
from . import keystuff as _ks

privkey = _ks.deserializeKey(
    '\x021\x01^\x96+!A\xb4r\xc7FE7\xad\xb46\xe8M)\xc9\xc3\xabbA\x83>\x87\xda'\
    '\x1d\xbc{V:\x98j\xff\x0c\x17)*N\xc8\x0cw\xd4\x9c\xd8>\xb6\x8b1\x01c\xe8'\
    '\xa2/\xe5L\xe1\x13$T\xb3\xa73Hn\xca\x92\xc7\xbc\xdc7\xc2\x88\xd0\xf8q'\
    '\x81\xdbW\x9d\xb7\xf8\xeb\x8e\x81\xb8\xef\xfb]\xfeF\x84N\xed\xedAw\x07'
    )
privkeyname = _ks.KeyName(privkey)
_db.addKeyOnlyToCache(privkey)
privkey = _db.privateKey(privkeyname)
pubkey = _db.publicKey(privkeyname)
pubkeyname = privkeyname

assert privkeyname == _ks.KeyName(pubkey)
