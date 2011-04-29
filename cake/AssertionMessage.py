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

#from .Message import Message as _Message
_Message = object
from .Assertion import Assertion as _Assertion
from cakeutils import fullname
from .keystuff import KeyName as _KeyName
import time as _time
import rfc3548

class AssertionMessage(_Message):
    "A message that's for anybody who gets it.  The message represents an\n"
    "assertion signed by one or more keys."
    __slots__ = ('_assertername', '_starttime', '_expiretime', '_msg')
    def __init__(self, msg_type, assertername, starttime, expiretime):
        _Message.__init__(self, msg_type, encrypted = False)
        self.assertername = assertername
        self.starttime = starttime
        self.expiretime = expiretime
        self._msg = None

    def setMessage(self, msg):
        "Set the message that the asserting is attesting to the truth of."
        if msg is None:
            self._msg = None
        elif isinstance(msg, _Assertion):
            self._msg = msg
            if msg.getAssertionType() is not None:
                self.msg_type = msg.getAssertionType()
        elif not isinstance(msg, str):
            try:
                msg = ''.join(iter(msg))
            except:
                raise TypeError("msg must be of one of these types: " + \
                                fullname(_Assertion) + \
                                " string, or an iterable container of strings.")
        self._msg = msg
    def getMessage(self):
        return self._msg
    def setAsserterName(self, assertername):
        self._assertername = _KeyName(assertername)
    def setStartTime(self, starttime):
        if (not (isinstance(starttime, int) or isinstance(starttime, long))) \
           or (starttime < 0) or (starttime >= 2**64):
            raise TypeError("starttime must be a positive integer number of "\
                            "milliseconds since January 1, 1970 00:00 UTC "\
                            "less than 18446744073709551616 (2**64)")
        self._starttime = starttime
    def setExpireTime(self, expiretime):
        if (not (isinstance(expiretime, int) or isinstance(expiretime, long))) \
               or (expiretime < 0) or (expiretime >= 2**64):
            raise TypeError("expiretime must be a positive integer number of "
                            "milliseconds since January 1, 1970 00:00 UTC "
                            "less than 18446744073709551616 (2**64)")
        self._expiretime = expiretime
    def getKeyNamesAbout(self):
        "Get a tuple of keys this assertion is saying something about."
        if isinstance(self.msg, str):
            return ()
        else:
            return self.msg.getKeyNamesAbout()
    def __repr__(self):
        msgrepr = _Message.__repr__(self)
        return "<CAKE AssertionMessage [ %s, %s, %s -> %s, %s ]>" % \
                     (msgrepr,
                      self.assertername,
                      _time.ctime(self._starttime / 1000.0),
                      _time.ctime(self._expiretime / 1000.0),
                      repr(self._msg and \
                           ((isinstance(self._msg, str) and \
                             self._msg[0:300]) or\
                            self._msg)))

    msg_class = property(lambda x: _Message.CLS_ASSERT, None, None,
                         "Dummy documentation.")
    assertername = property(lambda x: x._assertername, setAsserterName, None,
                            "The key that signs this assertion, who's owner "\
                            "is declaring the assertion to\nbe true.")
    starttime = property(lambda x: x._starttime, setStartTime, None,
                         "The time at which the assertion starts being true.")
    expiretime = property(lambda x: x._expiretime, setExpireTime, None,
                         "The time at which the assertion stops being true.")
    msg = property(lambda x: x._msg, setMessage, None,
                   "The message who's truth is being asserted.")
