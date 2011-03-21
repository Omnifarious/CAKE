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

from .longconvert import packcount as _packcount
from .longconvert import unpackcount as _unpackcount
from .errors import NotEnoughDataError

def packbytestr(bstr):
    """Convert a string of bytes into a length delimited string of
    bytes with the length in front."""
    return _packcount(len(bstr)) + bstr

def unpackbytestr(s, memo=None):
    """Convert a string of bytes or a memoryview prefixed by a length
    into a tuple of a bytestring of length 'length' and a bytestring
    or memoryview containing the bytes remaining in the original byte
    string."""
    if not isinstance(s, memoryview):
        s = memoryview(s)
    if memo is not None:
        count, off = memo
        news = s[off:]
    else:
        try:
            (count, news) = _unpackcount(s)
        except NotEnoughDataError as e:
            e.memo = None
            raise
        off = len(s) - len(news)
    if len(news) < count:
        raise NotEnoughDataError(count - len(news),
                                 "Not enough bytes to fully decode bytestring.",
                                  memo=(count, off))
    else:
        return (bytes(news), news[count:])
