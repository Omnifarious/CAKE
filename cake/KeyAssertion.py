# CAKE - Key Addressed Crypto Encapsulation reference protocol implementation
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
    """CAKE - Key Addressed Crypto Encapsulation sample protocol implementation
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

__version__ = '$Rev$'
__date__ = '$Date$'
__author__ = '$Author$'
__verinfo__ = {
    'URL': '$URL$',
    'Id': '$Id$'
    }

from rawcrypto import PublicKey as _PublicKey
from rawcrypto import PrivateKey as _PrivateKey
from cake.Assertion import Assertion as _Assertion
from cake.db import nameKey as _nameKey
import rfc3548 as _rfc3548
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
                _rfc3548.b2a_base32(_nameKey(self._key)))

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
        return (_nameKey(self._key),)

    dropdead = property(lambda x: x._dropdead, setDropDead, None,
                        "The time after which a key can be considered to be "\
                        "comprimised.")
    key = property(lambda x: x._key, setKey, None,
                   "The public key this assertion carries")
