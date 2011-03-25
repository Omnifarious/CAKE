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

class ParseError(Exception):
    """An attempt to parse CAKE data failed."""

class NotEnoughDataError(ParseError):
    """An attempt to parse CAKE data failed because there wasn't
    enough data.

    The dataneeded property gives a count of how many more bytes are
    needed before there is a chance (not a guarantee) that the parse
    will succeed."""

    def __init__(self, dataneeded, *args, **kargs):
        super(NotEnoughDataError, self).__init__(*args, **kargs)
        self._dataneeded = int(dataneeded)

    def __repr__(self):
        if len(self.args) > 0:
            return '%s(%d, %s)' % \
                (self.__class__.__name__, self._dataneeded,
                 ', '.join(repr(x) for x in self.args))
        else:
            return '%s(%d)' % (self.__class__.__name__, self._dataneeded)

    def __str__(self):
        return '%d bytes needed - %s' % \
            (self._dataneeded, super(NotEnoughDataError, self).__str__())

    @property
    def dataneeded(self):
        """How many more bytes of data are required before a parsing
        attempt may succeed."""
        return self._dataneeded
