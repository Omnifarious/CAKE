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

import cake.MailMessage as _cmm
from BinGenerator import BinGenerator
import cake.AdapterLib as _adlib

class MailMessage(BinGenerator):
    __slots__ = ('_mailmsg', '__weakref__')
    def __init__(self, mmsg):
        if not isinstance(mmsg, _cmm.MailMessage):
            raise TypeError("I can only generate binary representations for objects of type %s", repr(_cmm.MailMessage))
        self._mailmsg = mmsg
        super(MailMessage, self).__init__(_cmm)
    def next(self):
        if self._mailmsg:
            m = self._mailmsg.mailmsg.as_string(False)
            if m[-1] != "\n":
                m = m + "\n"
            self._mailmsg = None
            return m
        else:
            raise StopIteration()

_adlib.addAdapter(BinGenerator, _cmm.MailMessage, MailMessage)
