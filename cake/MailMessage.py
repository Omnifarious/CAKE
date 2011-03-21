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

from .UnicastBody import UnicastBody as _UnicastBody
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
