# CAKE - Key Addressed Crypto Encapsulation reference protocol implementation
# Copyright (C) 2004  Eric M. Hopper  <hopper@omnifarious.org>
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
Copyright (C) 2004  Eric M. Hopper  <hopper@omnifarious.org>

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
from urlparse import urlparse as _urlparse
import rfc3548

class LocationAssertion(_Assertion):
    __slots__ = ('_url', '_keyname')

    def __init__(self, keyname, url):
        self.keyname = keyname
        self.url = url

    def __repr__(self):
        return '<CAKE LocationAssertion [ %s @ url = %r ]>' % \
               (rfc3548.b2a_base32(self._keyname), self._url)

    def getAssertionType(self):
        return 1

    def setURL(self, url):
        if not (isinstance(url, str) or isinstance(url, unicode)):
            raise TypeError("url must be an ASCII or unicode string.")
        if len(url) <= 0:
            raise TypeError("url must contain at least one character.")
        tp = _urlparse(url)
        self._url = url

    def setKeyname(self, keyname):
        if not (isinstance(keyname, str) or (len(str) != 32)):
            raise TypeError('keyname must be a 32 character string.')
        self._keyname = keyname

    def getKeyNamesAbout(self):
        return (self._keyname,)

    url = property(lambda x: x._url, setURL, None,
                   "The URL describing the location of a CAKE entitiy.")
    keyname = property(lambda x: x._keyname, setKeyname, None,
                       "The key that's located at the URL.")
