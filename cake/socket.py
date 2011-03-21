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


__doc__ = """
A socket interface for CAKE.  Currently, it only supports CAKE type 0
messages (see http://www.cakem.net/v1/message_000.html and
http://www.cakem.net/v1/message.html).  I hope to eventually support the
full range of CAKE message types.  But, of course, the underlying CAKE
engine will have to support them first.  :-)
"""

from . import db as _db
from . import keystuff as _ks
try:
    from collections import deque as _deque
except ImportError, e:
    from p24substitutes import deque as _deque
from twisted.internet.defer import Deferred as _deferred
from twisted.internet.task import LoopingCall as _LoopingCall
import weakref as _weakref
from sys import stderr as _stderr

class _expiretask(object):
    debug = 0
    def __init__(self, sock):
        self.sock = _weakref.ref(sock)
        self.task = None
    def setTask(self, task):
        self.task = task
    def __call__(self):
        if (self.sock() is None):
            self.task.stop()
            del self.task
            del self.sock
        else:
            self.sock()._expiremsgs()
    def __del__(self):
        if debug:
            print >>_stderr, "_expiretask going away"

class socket(object):
    debug = 0
    def __init__(self, bindaddr, bindport):
        self.keyname = _ks.asKeyName(bindaddr)
        self.port = long(bindport)
        self.mykey = _db.privateKey(self.keyname)
        self.sendq = _deque()
        self.lastqsize = len(self.sendq)
        expiretask = _expiretask(self)
        expiretask.setTask(_LoopingCall(expiretask))
        expiretask.task.start(10.0)
    def sendto(self, toaddr, toport, msg):
        msgtuple = (_ks.asKeyName(toaddr), long(toport), msg, _deferred())
        self.sendq.append(msgtuple)
        return msgtuple[3]
    def recvfrom(self, fromaddr, fromport, msg):
        pass
    def _expiremsgs(self):
        if self.debug:
            print >>_stderr, "In %r._expiremsgs" % (self,)
        popnum = min(self.lastqsize, len(self.sendq))
        for i in xrange(0, popnum):
            msgtuple = self.sendq.popleft()
            msgtuple[3].errback(RuntimeError("Message expired."))
        self.lastqsize = len(self.sendq)
