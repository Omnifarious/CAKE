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

from .. import AdapterLib as _adlib

class BinGenerator(object):
    __slots__ = ()
    def __init__(self, ob):
        "Generate a binary representation of the given object.\n"
        if self.__class__ is BinGenerator:
            raise NotImplementedError()
    def __iter__(self):
        return self
    def next(self):
        raise StopIteration()

class strGenerator(BinGenerator):
    __slots__ = ('string', '__weakref__')
    def __init__(self, string):
        if not isinstance(string, str):
            raise TypeError("string must be of type str.")
        self.string = string
        super(strGenerator, self).__init__(string)
    def next(self):
        string = self.string
        if not string:
            raise StopIteration()
        self.string = None
        return string

class ustrGenerator(BinGenerator):
    __slots__ = ('string', '__weakref__')
    def __init__(self, string):
        if not isinstance(string, unicode):
            raise TypeError("string must be of type unicode.")
        self.string = string
        super(ustrGenerator, self).__init__(string)
    def next(self):
        string = self.string
        if not string:
            raise StopIteration()
        import codecs
        self.string = None
        return codecs.lookup('utf-8')[0](string)[0]

_adlib.addAdapter(BinGenerator, object, BinGenerator)
_adlib.addAdapter(BinGenerator, str, strGenerator)
try:
    _adlib.addAdapter(BinGenerator, unicode, ustrGenerator)
except NameError:
    pass

