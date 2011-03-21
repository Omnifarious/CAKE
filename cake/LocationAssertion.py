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
from .keystuff import asKeyName as _asKeyName
from urlparse import urlparse as _urlparse

class LocationAssertion(_Assertion):
    __slots__ = ('_url', '_keyname')

    def __init__(self, keyname, url):
        self.keyname = keyname
        self.url = url

    def __repr__(self):
        return '<CAKE LocationAssertion [ %s @ url = %r ]>' % \
               (self._keyname, self._url)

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
        self._keyname = _asKeyName(keyname)

    def getKeyNamesAbout(self):
        return (self._keyname,)

    url = property(lambda x: x._url, setURL, None,
                   "The URL describing the location of a CAKE entitiy.")
    keyname = property(lambda x: x._keyname, setKeyname, None,
                       "The name of the key that's located at the URL.")
