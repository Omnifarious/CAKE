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

from Message import Message as _Message
from UnicastBody import UnicastBody as _Body
import types as _types
from struct import pack as _pack

class UnicastMessage(_Message):
    """A single source, single destination CAKE message not requiring any
shared state between the source and destination aside from knowledge
of the other's public key."""
    __slots__ = ('srcname', 'destname', 'srccookie', 'destcookie',
                 '_srcname', '_destname', '_srccookie', '_destcookie',
                 '_msg')
    def __init__(self, msg_type,
                 srcname, destname,
                 srccookie, destcookie='\0'*6, encrypted=True):
        _Message.__init__(self, msg_type, encrypted=encrypted)
        self.srcname = srcname
        self.destname = destname
        self.srccookie = srccookie
        self.destcookie = destcookie
        self.msg = ""

    def setMessage(self, msg):
        """Set the message to a string, or a %r.
If set to a %r, the msg_type is also set from its getUnicastType
method.\n""" % (_Body, _Body)
        if isinstance(msg, _Body):
            self.msg_type = msg.getUnicastType()
        elif not isinstance(msg, str):
            raise TypeError("msg must be of type str, or %s." % repr(_Body))
        self._msg = msg
    def setSource(self, srcname):
        if (not isinstance(srcname, str)) or (len(srcname) != 32):
            raise TypeError("srcname must be a 32 character string.")
        self._srcname = srcname
    def setDest(self, destname):
        if (not isinstance(destname, str)) or (len(destname) != 32):
            raise TypeError("destname must be a 32 character string.")
        self._destname = destname
    def _checkCookie(self, cookie, name):
        usage = "%s must be a 6 character string, "\
                "or a positive integer < 2**48" % name
        if isinstance(cookie, str) and (len(cookie) != 6):
            raise TypeError(usage)
        if (isinstance(cookie, int) or isinstance(cookie, long)):
            if ((cookie < 0) or (cookie >= 2**48)):
                raise TypeError(usage)
            cookie = _pack('>Q', cookie)[-6:]
        return cookie
    def setSourceCookie(self, srccookie):
        self._srccookie = self._checkCookie(srccookie, "srccookie")
    def setDestCookie(self, destcookie):
        self._destcookie = self._checkCookie(destcookie, "srccookie")
    def __repr__(self):
        msgrepr = _Message.__repr__(self)
        myrepr = '<CAKE UnicastMessage [ %s, msg = [%s] ]>'
        msg = self._msg
        if isinstance(msg, _Body):
            msg = repr(msg)
        elif isinstance(msg, str):
            if len(msg) > 300:
                msg = "%s ..." % repr(msg[0:300])
            else:
                msg = repr(msg)
        else:
            assert 0
        return myrepr % (msgrepr, msg)

    msg_class = property(lambda x: _Message.CLS_UNICAST, None, None,
                         _Message.msg_class.__doc__)
    msg = property(lambda x: x._msg, setMessage, None,
                   "The actual body of the messag.  May be a str or a %s" %\
                   repr(_Body))
    srcname = property(lambda x: x._srcname, setSource, None,
                       "The source key id of this message.")
    destname = property(lambda x: x._destname, setDest, None,
                       "The destination key id of this message.")
    srccookie = property(lambda x: x._srccookie, setSourceCookie, None,
                         "A value used by the destination in reply messages.")
    destcookie = property(lambda x: x._destcookie, setDestCookie, None,
                          "The srccookie of the message this is a reply to, "\
                          "0 for messages that aren't a\nreply.")
