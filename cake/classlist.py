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

class classlist(object):
    def __init__(self):
        self.lst = list()
    def add(self, c):
        l = self.lst
        for i in xrange(0, len(l)):
            if issubclass(l[i], c):
                if not (c is l[i]):
                    l[i:i] = [c]
                return
        l.append(c)
    def matchlist(self, c):
        retl = list()
        l = self.lst
        for i in xrange(len(l) - 1, -1, -1):
            lc = l[i]
            if issubclass(c, lc):
                retl.append(lc)
        return retl
