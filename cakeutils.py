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

import array as _array

def fullname(o):
    """fullname(o) -> string

    Returns the fully qualified name for an object that has both a
    __module__ and __name__ attribute.

    >>> fullname(fullname)
    'cakeutils.fullname'
    """

    try:
        mn = o.__module__
        cn = o.__name__
        return mn + '.' + cn
    except:
        raise TypeError("Passed in type doesn't have a name.")

class file_as_bytestr(object):
    """Allow a file-like object that simply implements read to be
    treated as a byte array of limited (but undefined) size.
    Implements __getitem__ and __getslice__, each expecting an integer
    argument."""

    def __init__(self, fobj, maxbytes=(16 * 1024 * 1024)):
        self._fobj = fobj
        self._maxbytes = maxbytes
        self._buf = _array.array('b')

    def __getitem__(self, idx):
        if isinstance(idx, slice):
            return self._doslice(idx)
        if idx >= self._maxbytes:
            raise IndexError("index is out of range")
        self._readto(idx + 1)
        return self._buf[idx:idx+1].tostring()

    def _doslice(self, sliceparms):
        start, end, step = sliceparms.start, sliceparms.stop, sliceparms.step
        if step is not None:
            raise NotImplementedError("stepping is not implemented.")
        if start is None:
            start = 0;
        if start < 0:
            raise IndexError("Negative indexing is unsupported.")
        if end is None:
            if start == 0:
                return self
            if start > self._maxbytes:
                raise IndexError("start of slice is out of range.")
            self._readto(start - 1)
            retval = file_as_bytestr(self._fobj, self._maxbytes)
            retval._buf = self._buf[start:]
            return retval
        elif end < 0:
            raise IndexError("Negative indexing is unsupported.")
        elif end > self._maxbytes:
                raise IndexError("end of slice is out of range")
        else:
            self._readto(end)
            return self._buf[start:end].tostring()

    def _readto(self, idx_past_end):
        buf = self._buf
        while len(buf) < idx_past_end:
            readval = self._fobj.read(idx_past_end - len(buf))
            if len(readval) <= 0:
                raise IndexError("Trying to index past the end of the file.")
            buf.fromstring(readval)
