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

class Message(object):
    __slots__ = ('__weakref__', 'protocol', 'encrypted', 'msg_class', 'msg_type')
    CLS_UNICAST = 0
    CLS_ASSERT = 1
    CLS_SESSION = 2
    CLS_MULTICAST = 3
    CLS_EXPERIMENTAL = 7
    classcode = {}

    def __init__(self, msg_type, encrypted=True, protocol=1):
        self.protocol = protocol
        self.msg_type = msg_type
        self.encrypted = encrypted

    msg_class = property(lambda x: None, None, None,
                         "The class of a message.  None, or some member of "\
                         "classcode.keys()")

    def __repr__(self):
        return '<CAKE Message [ protocol = %d, msg_class = %s, '\
               'encrypted = %s, msg_type = %d ]>' % \
               (self.protocol,
                ((self.msg_class is not None) and \
                 Message.classcode[self.msg_class]) or None,
                (self.encrypted and 'True') or 'False',
                self.msg_type)
    def __str__(self):
        return self.__repr__()

def _initMessage():
    for tmp in Message.__dict__.items():
        if tmp[0][0:4] == 'CLS_':
            Message.classcode[tmp[1]] = tmp[0]

_initMessage()
