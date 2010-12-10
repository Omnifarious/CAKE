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

# Make sure we get the real Python types module later on.
from __future__ import absolute_import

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

__version__ = '$Rev$'[6:-2]
__date__ = '$Date$'[7:-2]
__author__ = '$Author$'[9:-2]
__verinfo__ = {
    'URL': '$URL$',
    'Id': '$Id$'
    }


class AdapterLib(object):
    __slots__ = ('lib')
    def __init__(self):
        self.lib = {}
    def getAdapter(self, to, frm):
        import types
        typeerr = "to must be a new style class, and frm must be instances of a new style class"
        if (type(to) is types.ClassType) or (type(frm) is types.InstanceType):
            raise TypeError(typeerr)
        if to.__class__ is not type:
            raise TypeError(typeerr)
        if frm.__class__ is type:
            raise TypeError(typeerr)
        frmclass = frm.__class__
        tolib = self.lib[to]
        frommro = frmclass.mro()
        for frmclass in frommro:
            choice = tolib.get(frmclass)
            if choice:
                return choice(frm)
        raise KeyError(frommro[0])
    def addAdapter(self, to, frm, adapter):
        import types
        typeerr = "to and frm must be new style classes, and adapter must be callable."
        if (type(to) is types.ClassType) or (type(frm) is types.ClassType):
            raise TypeError(typeerr)
        if to.__class__ is not type:
            raise TypeError(typeerr)
        if frm.__class__ is not type:
            raise TypeError(typeerr)
        if not callable(adapter):
            raise TypeError(typeerr)
        tolib = self.lib.get(to)
        if tolib is None:
            tolib = {frm: adapter}
            self.lib[to] = tolib
        else:
            tolib[frm] = adapter

_defaultlib = AdapterLib()
getAdapter = _defaultlib.getAdapter
addAdapter = _defaultlib.addAdapter
