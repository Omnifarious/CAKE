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

from cake.UnicastBody import UnicastBody as _UnicastBody
from email import message_from_string as _emailmessage_from_string
from email.Message import Message as _emailMessage

class MailMessage(_UnicastBody):
    __slots__ = ('_mailmsg')
    def __init__(self, mailmsg):
        self.mailmsg = mailmsg
    def getUnicastType(self):
        return 25L
    def setMailMsg(self, mailmsg):
        "Set the contained mail message to mailmsg.  If mailmsg is a string,\n\
it is parsed as an RFC822 mail message."
        if isinstance(mailmsg, _emailMessage):
            self._mailmsg = mailmsg
        elif isinstance(mailmsg, str):
            self._mailmsg = _emailmessage_from_string(mailmsg)
        else:
            raise TypeError("mailmsg must be of type %r or a string containing an RFC822 mail message." % _emailMessage)
    mailmsg = property(lambda x: x._mailmsg, setMailMsg, None,
                       ("The contained RFC822 message.  Always of type\n%r.\n" % _emailMessage) +
                       "You may set this to a string, but that string will be parsed as an\nRFC822 message and converted to the stated type.")
