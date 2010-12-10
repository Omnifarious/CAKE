# This file is part of BirthdayCAKE - Key Addressed Crypto
# Encapsulation reference protocol implementation
#
# Copyright 2003-2010  Eric M. Hopper  <hopper@omnifarious.org>
#
# BirthdayCAKE is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.  Foobar is distributed in the
# hope that it will be useful, but WITHOUT ANY WARRANTY; without even
# the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
# PURPOSE.  See the GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with Foobar.  If not, see <http://www.gnu.org/licenses/>.

__copyright__ = intern(
    """This file is part of BirthdayCAKE - Key Addressed Crypto
Encapsulation reference protocol implementation

Copyright 2003-2010  Eric M. Hopper  <hopper@omnifarious.org>

BirthdayCAKE is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.  Foobar is distributed in the
hope that it will be useful, but WITHOUT ANY WARRANTY; without even
the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
PURPOSE.  See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with Foobar.  If not, see <http://www.gnu.org/licenses/>.""")

__version__ = '$Rev$'
__date__ = '$Date$'
__author__ = '$Author$'
__verinfo__ = {
    'URL': '$URL$',
    'Id': '$Id$'
    }

from cake.LocationAssertion import LocationAssertion as _LocationAssertionType
from BinGenerator import BinGenerator
from Assertion import Assertion
import cake.AdapterLib as _adlib
from ..types import longconvert as _longconvert

class LocationAssertion(Assertion):
    def __init__(self, assertion):
        if not isinstance(assertion, _LocationAssertionType):
            raise TypeError("I can only generate binary representations for objects of type %s", repr(_LocationAssertionType))
        super(LocationAssertion, self).__init__(assertion)
        self.assertion = assertion
    def next(self):
        assertion = self.assertion
        self.assertion = None
        if not assertion:
            raise StopIteration()
        location = assertion.url.encode('utf-8')
        lenstr = _longconvert.packcount(len(assertion.keyname.rawName()) +
                                        len(location))
        return ''.join((lenstr, assertion.keyname.rawName(), location))

_adlib.addAdapter(BinGenerator, _LocationAssertionType, LocationAssertion)
