# CAKE - Key Addressed Crypto Encapsulation reference protocol implementation
# Copyright (C) 2004  Eric M. Hopper  <hopper@omnifarious.org>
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
Copyright (C) 2004  Eric M. Hopper  <hopper@omnifarious.org>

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

from email.MIMEMultipart import MIMEMultipart as _eMMessage
from email import message_from_string as _emsg_from_string
from cake.UnicastMessage import UnicastMessage as _UnicastMessage
from cake.MailMessage import MailMessage as _cMailMessage
import email.Utils as _mutils
from cake.keystuff import asKeyName as _asKeyName

class MailMessage(object):
    __slots__ = ( '_to', '_from', '_msglist', '__weakref__' )

    def __init__(self, msg = None, toname = None, fromname = None):
        self.toname = toname
        self.fromname = fromname
        self._msglist = (msg and [msg]) or []
        if (not toname) and msg:
            try:
                self._to = msg.destname
            except AttributeError, e:
                pass
        if (not fromname) and msg:
            try:
                self._from = msg.srcname
            except AttributeError, e:
                pass
    def asCAKEMailMessage(self):
        if len(self._msglist) <= 0:
            raise ValueError("msglist must have some messages in it.")
        umlist = filter(lambda m: isinstance(m, _UnicastMessage),
                        self._msglist)
        mailmsg = filter(lambda m: m.msg_type == 25, umlist)
        try:
            mailmsg = mailmsg[0].msg
            if isinstance(mailmsg, _cMessage):
                mailmsg = mailmsg.mailmsg
            else:
                mailmsg = _emsg_from_string(mailmsg)
        except:
            mailmsg = None
        date = (mailmsg and mailmsg.get('Date')) or \
               _mutils.formatdate(localtime=True)
        mid = (mailmsg and mailmsg.get('Message-Id')) or \
              _mutils.make_msgid('CAKE')
        m = _eMMessage()
        m['Subject'] = "This is a CAKE message."
        m['Date'] = date
        m['Message-Id'] = mid
    def _setMsgList(self, newlist):
        if not hasattr(self._msglist, '__getitem__'):
            # If the passed in list appears not to support random access,
            # transform it into one that does.
            self._msglist = list(newlist)
        else:
            self._msglist = newlist

    toname = property(lambda self: self._manualto,
                      lambda self, v: self._manualto = _asKeyName(v),
                      None,
                      "The manually set 'To:' header.  Shorts out guessing.")
    fromname = property(lambda self: self._manualfrom,
                          lambda self, v: self._manualfrom = _asKeyName(v),
                          None,
                          "The manually set 'From:' header.  Shorts out guessing.")
    msglist = property(lambda self: self._msglist, _setMsgList, None,
                       "The list of CAKE messages included in the message.")
