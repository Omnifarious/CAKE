# CAKE - Key Adressed Crypto Encapsulation reference protocol implementation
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

from __future__ import generators

__copyright__ = intern(
    """CAKE - Key Adressed Crypto Encapsulation sample protocol implementation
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

__version__ = {
    'Rev': '$Rev$',
    'Date': '$Date$',
    'Author': '$Author$',
    'URL': '$URL$',
    'Id': '$Id$'
    }

from Message import Message as _Message
import types as _types
from struct import pack as _pack

class UnicastMessage(_Message):
    """A single source, single destination CAKE message not requiring any
shared state between the source and destination aside from knowledge
of the other's public key."""
    __slots__ = ('srcname', 'destname', 'srccookie', 'destcookie',
                 '_srcname', '_destname', '_srccookie', '_destcookie',
                 '_msglist', '_hasgen')
    def __init__(self, msg_type,
                 srcname, destname,
                 srccookie, destcookie='\0'*6, encrypted=True):
        _Message.__init__(self, msg_type, encrypted=encrypted)
        self.srcname = srcname
        self.destname = destname
        self.srccookie = srccookie
        self.destcookie = destcookie
        self._msglist = []
        self._hasgen = False

    def addMessage(self, msg):
        "Append a string, or all the strings produced by an iterator of\n"\
        "strings to the end of your message.  String boundaries are not\n"\
        "preserved when doing a subsequent getMessage."
        if not isinstance(msg, _types.StringType):
            try:
                msg = iter(msg)
            except:
                raise TypeError("msg must be an iterator over strings, or a "\
                                "string.")
            self._hasgen = True
        self._msglist.append(msg)
    def getMessage(self):
        "Return a generator that will produce all a list strings that\n"\
        "form the message body.  If there are any generators in the message\n"\
        "body, this function is destructive."
        if self._hasgen:
            msglist = self._msglist
            self._msglist = []
            self._hasgen = False
        else:
            msglist = self._msglist[:]
        msglist.reverse()
        while len(msglist) > 0:
            # Use 'pop' to remove references to things as they're no longer
            # needed.  Try to be space efficient.
            m = msglist.pop()
            assert (isinstance(m, _types.StringType) or callable(m.next))
            if isinstance(m, _types.StringType):
                yield m
            else:
                # Assume that m is an iterator.
                for s in m:
                    if not isinstance(s, _types.StringType):
                        raise TypeError("Someone put in an iterator that "\
                                        "doesn't iterate over strings.\nThe "\
                                        "iterator returned an object of type "\
                                        "%s" % type(s), m)
                    yield s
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
        myrepr = '<CAKE UnicastMessage [ %s, %s ]>'
        if self._hasgen:
            return myrepr % (msgrepr, '<message data>')
        else:
            msgdata = ''.join(self.getMessage())
            if len(msgdata) > 300:
                msgdata = "msg = [%s ...]" % repr(msgdata[0:300])
            else:
                msgdata = "msg = [%s]" % repr(msgdata)
            return myrepr % (msgrepr, msgdata)
        assert 0

    msg_class = property(lambda x: _Message.CLS_UNICAST, None, None,
                         _Message.msg_class.__doc__)
    srcname = property(lambda x: x._srcname, setSource, None,
                       "The source key id of this message.")
    destname = property(lambda x: x._destname, setDest, None,
                       "The destination key id of this message.")
    srccookie = property(lambda x: x._srccookie, setSourceCookie, None,
                         "A value used by the destination in reply messages.")
    destcookie = property(lambda x: x._destcookie, setDestCookie, None,
                          "The srccookie of the message this is a reply to, "\
                          "0 for messages that aren't a\nreply.")
