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

import cake.types.longconvert as _lc
from .keystuff import KeyName as _KeyName
from collections import namedtuple as _namedtuple

class ID(object):
    """A capability ID. Different kinds of capability have different
    associated information.

    There are four major types of capability:

    System aliases (aka SYSTEM_ALIAS): These are global aliases that
    any CAKE node will recognize. These are shared with everybody, and
    so by definition they are sharable.

    Local aliases (aka LOCAL_ALIAS): This is an alias that a
    particular CAKE id uses to refer to a capability that has a longer
    name. It cannot be shared. In fact, the same id may refer to a
    radically different capability if used by a different CAKE id. You
    should basically consider the source CAKE id as part of the
    capability name.

    Normal (aka NORMAL): This is a normal capability.  Any CAKE id can
    use this name, but any given CAKE id will only know the correct
    name if it was told somehow.

    Unshareable (aka UNSHAREABLE): This is a capability that has been
    granted to you and only you. Like a local alias, it may not be
    shared, and may in fact refer to a completely different capability
    if someone else tries to use it.  You should basically consider
    the source CAKE id as part of the capability name.

    In the protocol capabilities are represented by a large number
    that includes the type information in the lower 2 bits. This
    combined id/type is called a 'full id'.

    >>> from .keystuff import a2KeyName as a2k
    >>> import cake.types.longconvert as lc
    >>> k1name = a2k('VQXAAFPIUIIN736K6EINLQPYEBX6DSUPFHSVVF3CNEOGVSJDPBJA')
    >>> i = ID(ID.NORMAL, 0x1a072)
    >>> i
    <capability.ID NORMAL 1a072>
    >>> i = ID(ID.NORMAL, 0x1a072, k1name)
    Traceback (most recent call last):
      ...
    ValueError: ownername specified for shareable capability.
    >>> i = ID(ID.LOCAL_ALIAS, 0x5)
    Traceback (most recent call last):
      ...
    ValueError: ownername not specified for unshareable capability.
    >>> i = ID(ID.UNSHAREABLE, 0x1a072)
    Traceback (most recent call last):
      ...
    ValueError: ownername not specified for unshareable capability.
    >>> i = ID(ID.SYSTEM_ALIAS, 0x5, k1name)
    Traceback (most recent call last):
      ...
    ValueError: ownername specified for shareable capability.
    >>> i = ID(ID.UNSHAREABLE, 0x1a072, k1name)
    >>> i
    <capability.ID UNSHAREABLE 1a072:VQXAAFPIUIIN736K6EINLQPYEBX6DSUPFHSVVF3CNEOGVSJDPBJA>
    >>> i = ID(ID.UNSHAREABLE, 2**4078-1, k1name)
    >>> i
    <capability.ID UNSHAREABLE 3fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff:VQXAAFPIUIIN736K6EINLQPYEBX6DSUPFHSVVF3CNEOGVSJDPBJA>
    >>> lc.packcount(i.full_id) and None
    >>> i = ID(ID.UNSHAREABLE, 2**4078, k1name)
    Traceback (most recent call last):
      ...
    ValueError: 400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000 is not a valid capability id.
    >>> i = ID(ID.UNSHAREABLE, 0, k1name)
    >>> i
    <capability.ID UNSHAREABLE 0:VQXAAFPIUIIN736K6EINLQPYEBX6DSUPFHSVVF3CNEOGVSJDPBJA>
    >>> i = ID(ID.UNSHAREABLE, -1, k1name)
    Traceback (most recent call last):
      ...
    ValueError: -1 is not a valid capability id.
    """

    __slots__ = ('__weakref__', '_type', '_baseid', '_ownername')

    SYSTEM_ALIAS = 0
    LOCAL_ALIAS = 1
    NORMAL = 2
    UNSHAREABLE = 3

    BASEID_MIN = _lc.MIN_COUNT_VAL >> 2
    BASEID_MAX = _lc.MAX_COUNT_VAL >> 2

    def __init__(self, typeid, baseid, ownername=None):
        """Create a capability id from the component parts, the type,
        the id itself, and possibly (depending on the type) the CAKE
        name of the 'owner' of the capability."""
        if typeid not in (ID.SYSTEM_ALIAS, ID.LOCAL_ALIAS,
                          ID.NORMAL, ID.UNSHAREABLE):
            raise ValueError("Invalid type id %r" % (typeid,))
        if not (self.BASEID_MIN <= baseid <= self.BASEID_MAX):
            raise ValueError("%x is not a valid capability id." % (baseid,))
        self._type = typeid
        self._baseid = baseid
        if ownername is not None:
            if not isinstance(ownername, _KeyName):
                raise TypeError("ownername must be a KeyName.")
            if typeid not in (ID.LOCAL_ALIAS, ID.UNSHAREABLE):
                raise ValueError("ownername specified for shareable capability.")
        if (ownername is None) and typeid in (ID.LOCAL_ALIAS, ID.UNSHAREABLE):
            raise ValueError("ownername not specified for unshareable "
                             "capability.")
        self._ownername = ownername

    @classmethod
    def fromFullID(cls, fullid, source):
        """Given the fullid (presumably from the wire) and a source,
        return a capability ID. The ID may or may not include the
        source as an owner name, depending on the type information in
        fullid and the resulting ID type."""
        typeid = fullid & 0x3
        baseid = fullid >> 2
        return cls(typeid, baseid) \
            if typeid not in (ID.LOCAL_ALIAS, ID.UNSHAREABLE) \
            else cls(typeid, baseid, ownername=source)

    def __repr__(self):
        typename = {ID.SYSTEM_ALIAS: "SYSTEM_ALIAS",
                    ID.LOCAL_ALIAS: "LOCAL_ALIAS",
                    ID.NORMAL: "NORMAL",
                    ID.UNSHAREABLE: "UNSHAREABLE"}[self._type]
        capname = hex(self._baseid)[2:]
        if capname[-1] in 'lL':
            capname = capname[:-1]
        if not self.is_shareable:
            capname = capname + ':' + self._ownername.printableName()
        return "<capability.ID %s %s>" % (typename, capname)

    def __hash__(self):
        return hash((self._type, self._baseid, self._ownername))

    def __cmp__(self, other):
        return cmp((self._type, self._baseid, self._ownername),
                   (other._type, other._baseid, other._ownername))

    @property
    def type_id(self):
        """One of the constants SYSTEM_ALIAS, LOCAL_ALIAS, NORMAL or
        UNSHAREABLE"""
        return self._type
    @property
    def full_id(self):
        """The capability identifer as it appears on the wire, with
        the type informtion encoded in the low bits."""
        return (self._baseid << 2) | (self._type & 0x03)
    @property
    def owner_name(self):
        """It is the key name of the owner of a capability if the
        capability isn't shareable.

        If the capability is shareable, access this property raises an
        AttributeError."""
        if self.is_shareable:
            raise AttributeError("'%s' object has no attribute 'owner_name'" % \
                                     (type(self).__name__,))
        return self._ownername
    @property
    def is_shareable(self):
        """Can this capability be shared?"""
        return self._type in (ID.SYSTEM_ALIAS, ID.NORMAL)
    @property
    def is_alias(self):
        """Is this capability short alias for a longer name?"""
        return self._type in (ID.SYSTEM_ALIAS, ID.LOCAL_ALIAS)

Message = _namedtuple('Message', ('srcname', 'dstname', 'destcap',
                                  'session', 'transport', 'body'))

class Handler(object):
    """The very simple interface for message handlers.  Message
    handlers do not generally know which capability they're the
    handler for so one handler can multiple capabilities (which are
    effectively all different names for the same capability)."""
    def handleMessage(self, msg, seenlst=frozenset()):
        """If you forward the message on in a way that might cause a
        loop, you should call the next handle message with a new
        seenlst frozenset that contains (msg.dstname,
        msg.destcap.full_id)"""
        raise NotImplementedError("Abstract class.")

class AliasHandler(Handler):
    """A handler that forwards on to another handler. Adds to seenlst
    to prevent alias loops.

    >>> from .keystuff import a2KeyName as a2k
    >>> k1name = a2k('VQXAAFPIUIIN736K6EINLQPYEBX6DSUPFHSVVF3CNEOGVSJDPBJA')
    >>> k2name = a2k('EWMWNJZODDXB3GV3GHILJ2T76ZDVDQPTJSG75ZBLMZ4RYD3ZFXQQ')
    >>> class DummyHandler(Handler):
    ...     def __init__(self):
    ...         self.msglist = []
    ...     def handleMessage(self, msg, seenlst=frozenset()):
    ...         self.msglist.append((msg, seenlst))
    >>> dummy = DummyHandler()
    >>> aliascap = ID(ID.LOCAL_ALIAS, 0x2, k1name)
    >>> aliasedcap = ID(ID.NORMAL, 0x5377)
    >>> aliashdlr = AliasHandler(dummy, aliasedcap)
    >>> msg = Message(k1name, k2name, aliascap, None, None, b'fred')
    >>> aliashdlr.handleMessage(msg)
    >>> len(dummy.msglist)
    1
    >>> len(dummy.msglist[0][1])
    1
    >>> (k2name, 9) in dummy.msglist[0][1]
    True
    >>> msg == dummy.msglist[0][0]._replace(destcap=aliascap)
    True
    >>> aliascap = ID(ID.SYSTEM_ALIAS, 0x70)
    >>> aliasedcap = ID(ID.UNSHAREABLE, 0x61f71, k1name)
    >>> aliashdlr = AliasHandler(dummy, aliasedcap)
    >>> msg = Message(k1name, k2name, aliascap, None, None, b'fred')
    >>> dummy.msglist = []
    >>> aliashdlr.handleMessage(msg)
    Traceback (most recent call last):
      ...
    RuntimeError: Shareable alias capability may not alias non-shareable capability.
    >>> aliascap = ID(ID.LOCAL_ALIAS, 0x3, k2name)
    >>> msg = Message(k1name, k2name, aliascap, None, None, b'fred')
    >>> aliashdlr.handleMessage(msg)
    Traceback (most recent call last):
      ...
    RuntimeError: Non shareable aliases cannot be used to alias one entity's non-shareable capability to another entity's non-shareable capability.
    >>> aliascap = ID(ID.UNSHAREABLE, 0x3, k1name)
    >>> msg = Message(k1name, k2name, aliascap, None, None, b'fred')
    >>> aliashdlr.handleMessage(msg)
    Traceback (most recent call last):
      ...
    RuntimeError: Destination capability not an alias in alias handler!
    >>> aliascap = ID(ID.LOCAL_ALIAS, 0x8, k1name)
    >>> aliashdlr = AliasHandler(aliashdlr, aliascap)
    >>> alias1 = aliascap
    >>> aliascap = ID(ID.LOCAL_ALIAS, 0x3, k1name)
    >>> msg = Message(k1name, k2name, aliascap, None, None, b'fred')
    >>> aliashdlr.handleMessage(msg)
    >>> len(dummy.msglist)
    1
    >>> len(dummy.msglist[0][1])
    2
    >>> (k2name, aliascap.full_id) in dummy.msglist[0][1]
    True
    >>> (k2name, alias1.full_id) in dummy.msglist[0][1]
    True
    >>> msg == dummy.msglist[0][0]._replace(destcap=aliascap)
    True
    """
    def __init__(self, handler, aliasedcap):
        """handler is the destination Handler for this alias, and
        aliasedcap is the capability id this is an alias for."""
        if not isinstance(handler, Handler):
            raise TypeError("handler must be derived from Handler.")
        self._handler = handler
        if not isinstance(aliasedcap, ID):
            raise TypeError("aliasedcap must be a type id")
        self._aliasedcap = aliasedcap

    def handleMessage(self, msg, seenlst=frozenset()):
        if not msg.destcap.is_alias:
            raise RuntimeError("Destination capability not an alias in alias "
                               "handler!")
        if msg.destcap.is_shareable and not self._aliasedcap.is_shareable:
            raise RuntimeError("Shareable alias capability may not alias "
                               "non-shareable capability.")
        if not msg.destcap.is_shareable and not self._aliasedcap.is_shareable \
                and msg.destcap.owner_name is not self._aliasedcap.owner_name:
            raise RuntimeError("Non shareable aliases cannot be used to alias "
                               "one entity's non-shareable capability to "
                               "another entity's non-shareable capability.")
        nextseen = (msg.dstname, msg.destcap.full_id)
        if seenlst is None:
            seenlst = frozenset((nextseen,))
        elif nextseen not in seenlst:
            seenlst = seenlst.union(frozenset((nextseen,)))
        else: # nextseen was found
            raise RuntimeError("Alias cycle detected!")
        newmsg = msg._replace(destcap=self._aliasedcap)
        return self._handler.handleMessage(newmsg, seenlst)
