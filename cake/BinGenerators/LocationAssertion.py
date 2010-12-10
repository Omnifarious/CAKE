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
