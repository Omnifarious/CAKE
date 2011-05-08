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

from .keystuff import KeyName as _KeyName
from collections import namedtuple as _namedtuple
import weakref as _weakref
import threading as _threading
import bisect as _bisect

SymKeyData = _namedtuple('SymKeyData', ('enc_key', 'enc_nonce', 'hmac_key'))

class ByteRange(object):
    """This holds a byte range that has been used as part of a
    session. This is needed to detect whether or not a sequence byte
    is ever re-used. With CTR encryption this represents a horrible
    security hole if it happens.

    Though, for some transports, resending the exact same contents may
    be a form of redundancy that's needed for reliability, and this
    use does not represent a security risk.

    Additionally, it is used to prevent replay attacks.

    >>> range1 = ByteRange(0, 100)
    >>> range2 = ByteRange(150, 200)
    >>> range1.overlaps(range2)
    False
    >>> range1.adjacentto(range2)
    False
    >>> range2.overlaps(range1)
    False
    >>> range2.adjacentto(range1)
    False
    >>> range1 < range2
    True
    >>> range2 < range1
    False
    >>> range3 = range1.combine(range2)
    >>> range1.overlaps(range3)
    True
    >>> range2.overlaps(range3)
    True
    >>> (range3.start, range3.end) == (0, 200)
    True
    >>> range3 == ByteRange(0, 200)
    True
    >>> class FakeTransport(object):
    ...    pass
    >>> fake_transport1 = FakeTransport()
    >>> fake_transport2 = FakeTransport()
    >>> range1 = ByteRange(200, 500, fake_transport1)
    >>> range2 = ByteRange(500, 1000, fake_transport2)
    >>> range3.adjacentto(range1)
    True
    >>> range3.adjacentto(range2)
    False
    >>> range2.adjacentto(range1)
    True
    >>> range3 = range3.combine(range1)
    >>> range3.in_use_by is fake_transport1
    True
    >>> range3 == ByteRange(0, 500)
    True
    >>> range3.adjacentto(range2)
    True
    >>> range1 = range3.combine(range2)
    >>> range1 is None
    True
    >>> range2.in_use_by is fake_transport2
    True
    >>> del fake_transport2
    >>> range2.in_use_by is None
    True
    >>> range1 = range3.combine(range2)
    >>> range1 is None
    True
    >>> range2
    <ByteRange [500, 1000)>
    >>> range3 #doctest: +ELLIPSIS
    <ByteRange [0, 500) (used by ...)>
    """
    __slots__ = ('__weakref__', '_start', '_end', '_in_use_by')

    def __init__(self, start, end, in_use_by=None):
        if end < start:
            raise ValueError("end must be >= start")
        if start < 0:
            raise ValueError("start and end must be greater than 0.")
        self._start = start
        self._end = end
        self._in_use_by = None
        if in_use_by is not None:
            self.in_use_by = in_use_by

    def combine(self, other):
        """Return the combination of two non-overlapping ranges into
        one range. If they are not in use by the same transport, they
        cannot be combined.  If the first range is not in use by any
        transport, a new range is created that's used by the second's
        transport.

        None is returned if the ranges cannot be combined.

        The returned range will be a range that begins at the earliest
        byte in both ranges and ends one past the last byte in both
        ranges."""
        first, second = sorted((self, other))
        in_use_by = (first.in_use_by if first.in_use_by is not None \
                         else second.in_use_by)
        if in_use_by is not second.in_use_by:
            # Non-matching transports.
            return None
        if (first._end <= second._start):
            return ByteRange(first._start, second._end, in_use_by)
        else:
            # They overlap
            return None

    def overlaps(self, other):
        """This calculates if two regions overlap. This is complicated
        by the fact that active regions must preserve some padding at
        the end in case more messages come in on the transport that's
        using them."""
        padding = (0 if self.in_use_by is other.in_use_by else 64)
        first, second = sorted((self, other))
        if first.in_use_by is None:
            # If it's not associated with a transport, no padding is neccessary
            padding = 0
        return (first._end + padding) > second._start

    def adjacentto(self, other):
        """Returns true if the two ranges are adjacent (i.e. one ends
        exactly where the other begins)."""
        first, second = sorted((self, other))
        return first._end == second._start

    def __cmp__(self, other):
        return cmp((self._start, self._end), (other._start, other._end))

    def __hash__(self):
        return hash((self._start, self._end))

    def __repr__(self):
        in_use_by = self.in_use_by
        suffix = ('>' if in_use_by is None \
                      else (' (used by %r)>' % (in_use_by,)))
        return "<ByteRange [%d, %d)%s" % \
            (self._start, self._end, suffix)

    def __getstate__(self):
        # For pickling the transport does not matter.
        return (self._start, self._end)

    def __setstate__(self, vals):
        self._start = vals[0]
        self._end = vals[1]
        self._in_use_by = None

    @property
    def start(self):
        """Index of first byte of region."""
        return self._start

    @property
    def end(self):
        """Index of one past last byte of region."""
        return self._end

    @property
    def in_use_by(self):
        """Which transport, if any, is using this range?"""
        local_in_use = self._in_use_by
        if local_in_use is not None:
            # It must be a weak reference because of the setter.
            local_in_use = local_in_use()
            if local_in_use is None:
                self._in_use_by = None
        return local_in_use

    @in_use_by.setter
    def in_use_by(self, new_in_use):
        # Weakly reference transports so that if they are destroyed
        # the range is automatically disassociated.
        if (new_in_use is not None) and \
                (not isinstance(new_in_use, _weakref.ref)):
            new_in_use = _weakref.ref(new_in_use)
        self._in_use_by = new_in_use

class RangeOverlapError(ValueError):
    def __init__(self, msg, range1, range2):
        super(RangeOverlapError, self).__init__(msg)
        self.range1 = range1
        self.range2 = range2

class RangeList(list):
    """A set of byte ranges representing which sequence numbers have
    been used (and thus cannot be re-used) in a session.

    This class may be derived from list, but if you use any list
    methods that modify the list, the class invariants are not
    guaranteed to be maintained. Additionally, instances of this class
    are often accessed from different threads, and this is something
    else to keep in mind when using it (though add_range and
    get_overlaps will return consistent results since they lock the
    list while they work).

    >>> class FakeTransport(object):
    ...    pass
    >>> lst = RangeList()
    >>> lst
    []
    >>> lst.add_range(ByteRange(0, 100))
    >>> lst
    [<ByteRange [0, 100)>]
    >>> tr1 = FakeTransport()
    >>> lst.add_range(ByteRange(100, 200, tr1))
    >>> lst #doctest: +ELLIPSIS
    [<ByteRange [0, 200) (used by <...FakeTransport object...>)>]
    >>> lst.add_range(ByteRange(200, 300)) #doctest: +ELLIPSIS
    Traceback (most recent call last):
      ...
    RangeOverlapError: Exisiting range <ByteRange [0, 200) (used by <...FakeTransport object at...>)> overlaps with new range <ByteRange [200, 300)>
    >>> lst.add_range(ByteRange(300, 400))
    >>> lst #doctest: +ELLIPSIS
    [<ByteRange [0, 200) (used by <...FakeTransport object at...>)>, <ByteRange [300, 400)>]
    >>> del tr1
    >>> lst.add_range(ByteRange(200, 300))
    >>> lst
    [<ByteRange [0, 400)>]
    >>> tr1 = FakeTransport()
    >>> lst.add_range(ByteRange(400, 500, tr1))
    >>> lst #doctest: +ELLIPSIS
    [<ByteRange [0, 500) (used by <...FakeTransport object at...>)>]
    >>> import pickle
    >>> s = pickle.dumps(lst, pickle.HIGHEST_PROTOCOL)
    >>> lst2 = pickle.loads(s)
    >>> lst2
    [<ByteRange [0, 500)>]
    >>> lst #doctest: +ELLIPSIS
    [<ByteRange [0, 500) (used by <...FakeTransport object at...>)>]
    >>> lst2._last_used_idx is None
    True
    >>> lst._last_used_idx == lst2._last_used_idx
    False
    """
    def __init__(self, lst=None):
        """Can be initialized with a plain old list."""
        if lst is not None:
            super(RangeList, self).__init__(lst)
        else:
            super(RangeList, self).__init__()
        self._mutex = _threading.Lock()
        self._last_used_idx = None # An optimization for a common case.
    def __getstate__(self):
        return ()
    def __setstate__(self, state):
        self._mutex = _threading.Lock()
        self._last_used_idx = None # An optimization for a common case.
    def add_range(self, byterange):
        """Add a range to the list, making sure the range is inserted
        in order, and throwing an exception if the added range would
        overlap another."""
        with self._mutex:
            found_region_idx = None
            last_used_idx = self._last_used_idx
            should_insert = True
            prev_region_idx = None
            # One common case is that new regions will be added that extend
            # the most recently used existing ones.  This will happen in the
            # case of a stream oriented transport like TCP updating the list
            # of regions as new data is arriving.  This code tries to handle
            # that common case efficiently.
            if last_used_idx is not None:
                prev_region = self[last_used_idx]
                if (prev_region < byterange) and \
                        prev_region.adjacentto(byterange):
                    prev_region_idx = last_used_idx
                    next_region_idx = prev_region_idx + 1
            if prev_region_idx is None:
                next_region_idx = _bisect.bisect_right(self, byterange)
                prev_region_idx = next_region_idx - 1
                prev_region = (None if prev_region_idx < 0 \
                                   else self[prev_region_idx])
            next_region = (None if next_region_idx >= len(self) \
                               else self[next_region_idx])
            if (prev_region is not None) and prev_region.overlaps(byterange):
                raise RangeOverlapError("Exisiting range %r overlaps with new "
                                        "range %r" % (prev_region, byterange),
                                        prev_region, byterange)
            if (next_region is not None) and byterange.overlaps(next_region):
                raise RangeOverlapError("Exisiting range %r overlaps with new "
                                        "range %r" % (next_region, byterange),
                                        next_region, byterange)
            if (prev_region is not None) and prev_region.adjacentto(byterange):
                combined = prev_region.combine(byterange)
                prev_region = None
                if combined is not None:
                    self[prev_region_idx] = combined
                    byterange = combined
                    self._last_used_idx = prev_region_idx
                    should_insert = False
            if (next_region is not None) and byterange.adjacentto(next_region):
                combined = byterange.combine(next_region)
                next_region = None
                if combined is not None:
                    if should_insert:
                        self[next_region_idx] = combined
                        byterange = combined
                        self._last_used_idx = next_region_idx
                        should_insert = False
                    else:
                        assert byterange is self[prev_region_idx]
                        self[prev_region_idx] = combined
                        byterange = combined
                        self.pop(next_region_idx)
            if should_insert:
                self.insert(next_region_idx, byterange)
                self._last_used_idx = next_region_idx
    def get_overlaps(self, byterange):
        with self._mutex:
            start = _bisect.bisect_left(self, byterange)
            if (start > 0) and self[start - 1].overlaps(byterange):
                start -= 1
            endrange = ByteRange(byterange.end, byterange.end)
            end = _bisect.bisect_left(self, endrange, start)
            return RangeList(self[start:end])


class Session(object):
    __slots__ = ('__weakref__', '_srckey', '_destkey', '_sid', '_keydata',
                 '_is_outgoing',
                 '_used_regions',
                 '_transports', '_transports_mutex',
                 '_cplty_handle_map')

    def __init__(self, srckey, destkey, is_outgoing, sid, keydata):
        self._srckey = _KeyName(srckey)
        self._destkey = _KeyName(destkey)
        self._is_outgoing = (is_outgoing and True) or False
        self._sid = sid
        self._keydata = keydata
        self._used_regions = RangeList()
        self._cplty_handle_map = {}
        self._init_ephemeral_state()

    def _init_ephemeral_state(self):
        self._transports = _weakref.WeakSet()
        self._transports_mutex = _threading.Lock()

    def __getstate__(self):
        # For pickling
        return (self._srckey.rawName(), self._destkey.rawName(),
                self._is_outgoing, self._sid,
                self._keydata.enc_key, self._keydata.enc_nonce,
                self._keydata.hmac_key,
                self._used_regions,
                self._cplty_handle_map)
    def __setstate__(self, state):
        self._srckey = _KeyName(state[0])
        self._destkey = _KeyName(state[1])
        self._is_outgoing = state[2]
        self._sid = state[3]
        self._keydata = SymKeyData(enc_key=state[4],
                                   enc_nonce=state[5],
                                   hmac_key=state[6])
        self._used_regions = state[7]
        self._cplty_handle_map = state[8]
        self._init_ephemeral_state()

    def __hash__(self):
        return hash((self._srckey, self._destkey, self._sid))

    def __cmp__(self, other):
        return cmp((self._srckey, self._destkey, self._sid),
                   (other._srckey, other._destkey, other._sid))

    def addTransport(self, transport, starting=0):
        with self._transports_mutex:
            self._transports.add(transport)

    def bytesArrived(self, byterange):
        transport = byterange.in_use_by
        self._used_regions.add_range(byterange)
        if transport is not None:
            with self._transports_mutex:
                self._transports.setdefault(transport, byterange.end)
                if self._transports[transport] < byterange.end:
                    self._transports[transport] = byterange.end

    def iterRanges(self):
        return iter(self._used_regions)

    @property
    def transports(self):
        """A list of all the active transports that are handling this
        session. This is an actual list, not an iterator."""
        with self._transports_mutex:
            return list(self._transports.keys())

    @property
    def srckey(self):
        """The key that created the session."""
        return self._srckey

    @property
    def destkey(self):
        """The key received the session creation request."""
        return self._destkey

    @property
    def localkey(self):
        """The key that we are required to know the private key of."""
        return (self._srckey if self._is_outgoing else self._destkey)

    @property
    def xenokey(self):
        """The key that we probably don't know the private key of."""
        return (self._destkey if self._is_outgoing else self._srckey)

    @property
    def sessid(self):
        """The id number of the session."""
        return self._sid

    @property
    def keydata(self):
        """THe key data for this session."""
        return self._keydata
