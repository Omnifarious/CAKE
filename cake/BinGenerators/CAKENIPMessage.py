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

from .. import CAKENIPMessage as _cnp
from .BinGenerator import BinGenerator
from .. import AdapterLib as _adlib
from ..types import longconvert as _lc

class CAKENIPRequest(BinGenerator):
    __slots__ = ('request', '__weakref__')
    def __init__(self, request):
        if not isinstance(request, _cnp.CAKENIPRequest):
            raise TypeError("I can only generate binary representations for objects of type %s", repr(_cnp.CAKENIPRequest))
        self.request = request
        super(CAKENIPRequest, self).__init__(request)
    def next(self):
        if self.request:
            req = self.request
            from cStringIO import StringIO
            out = StringIO()
            out.write(req.keyname.rawName())
            out.write((req.bykey and chr(1)) or chr(0))
            out.write(_lc.packcount(req.maxresponsesize))
            out.write(_lc.packcount(len(req.asserttypes)))
            for asrt in req.asserttypes:
                out.write(_lc.packcount(asrt))
            out.write(_lc.packcount(len(req.relevantkeys)))
            for keyname in req.relevantkeys:
                out.write(keyname.rawName())
            self.request = None
            return out.getvalue()
        else:
            raise StopIteration()

class CAKENIPMessage(BinGenerator):
    __slots__ = ('cnpmsg', '_gen', '__weakref__')
    def __init__(self, cnpmsg):
        if not isinstance(cnpmsg, _cnp.CAKENIPMessage):
            raise TypeError("I can only generate binary representations for objects of type %s", repr(_cnp.CAKENIPMessage))
        self.cnpmsg = cnpmsg
        self._gen = None
        super(CAKENIPMessage, self).__init__(cnpmsg)
    def _gen_next(self):
        cnpmsg = self.cnpmsg
        yield _lc.packcount(len(cnpmsg.questions))
        for question in cnpmsg.questions:
            yield ''.join(_adlib.getAdapter(BinGenerator, question))
        yield _lc.packcount(len(cnpmsg.publicanswers))
        for answer in cnpmsg.publicanswers:
            answer = ''.join(_adlib.getAdapter(BinGenerator, answer))
            yield _lc.packcount(len(answer))
            yield answer
        yield _lc.packcount(len(cnpmsg.privateanswers))
        for answer in cnpmsg.privateanswers:
            answer = ''.join(_adlib.getAdapter(BinGenerator, answer))
            yield _lc.packcount(len(answer))
            yield answer
        self.cnpmsg = None
    def next(self):
        if (not self._gen) and self.cnpmsg:
            self._gen = self._gen_next()
        if not self._gen:
            raise StopIteration()
        else:
            return self._gen.next()

_adlib.addAdapter(BinGenerator, _cnp.CAKENIPRequest, CAKENIPRequest)
_adlib.addAdapter(BinGenerator, _cnp.CAKENIPMessage, CAKENIPMessage)
