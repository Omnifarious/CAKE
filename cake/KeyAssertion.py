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

from rawcrypto import PublicKey as _PublicKey
from rawcrypto import PrivateKey as _PrivateKey
from .Assertion import Assertion as _Assertion
from .keystuff import KeyName as _KeyName
from cakeutils import fullname
import time as _time

class KeyAssertion(_Assertion):
    __slots__ = ('_dropdead', '_key')

    def __init__(self, dropdead, key):
        self.dropdead = dropdead
        self.key = key

    def __repr__(self):
        return '<CAKE KeyAssertion [ dropdead = %s, key = %s ]>' % \
               (_time.ctime(self._dropdead / 1000),
                _KeyName(self._key).printableName())

    def getAssertionType(self):
        return 0

    def setDropDead(self, dropdead):
        if (dropdead < 0) or (dropdead >= 2**64):
            raise TypeError("dropdead must be a valid CAKE time.")
        self._dropdead = dropdead

    def setKey(self, key):
        if isinstance(key, _PublicKey):
            self._key = key
        elif isinstance(key, _PrivateKey):
            self._key = key.publicKey()
        else:
            raise TypeError("key must be of type " + fullname(_PublicKey) + \
                            " or " + fullname(_PrivateKey))

    def getKeyNamesAbout(self):
        return (_KeyName(self._key),)

    dropdead = property(lambda x: x._dropdead, setDropDead, None,
                        "The time after which a key can be considered to be "\
                        "comprimised.")
    key = property(lambda x: x._key, setKey, None,
                   "The public key this assertion carries")
