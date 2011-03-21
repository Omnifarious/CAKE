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

_cipherlist = (
    'DHE-RSA-AES256-SHA',
    'DHE-DSS-AES256-SHA',
    'AES256-SHA',
    'EDH-RSA-DES-CBC3-SHA',
    'EDH-DSS-DES-CBC3-SHA',
    'DES-CBC3-SHA',
    'DHE-RSA-AES128-SHA',
    'DHE-DSS-AES128-SHA',
    'AES128-SHA',
    'DHE-DSS-RC4-SHA',
    'KRB5-RC4-SHA',
    'RC4-SHA',
    'KRB5-DES-CBC3-SHA'
    )

import OpenSSL.SSL as _SSL
import socket as _socket

import imaplib

def _buflistindex(buflst, x):
    foundnl = None
    for i in xrange(0, len(buflst)):
        try:
            foundnl = (i, buflst[i].index(x))
            break
        except:
            pass
    if foundnl is None:
        raise ValueError('buflistindex(lst, x): x not found in any elements of lst')
    return foundnl

class IMAP4_SSL(imaplib.IMAP4):
    _sslcontext = _SSL.Context(_SSL.TLSv1_METHOD)
    _sslcontext.set_cipher_list(':'.join(_cipherlist) + ':@STRENGTH')

    def __init__(self, host = '', port = None, sslcontext = None):
        self.sslcontext = sslcontext or self._sslcontext
        imaplib.IMAP4.__init__(self, host, port)

    def open(self, host, port):
        """Setup connection to remote SSL IMAP server on "host:port".
This connection will be used by the routines:
    read, readline, send, shutdown."""
        addrinf = _socket.getaddrinfo(host,
                                      ((port is None) and 'imaps') or None)
        addrinf = filter(lambda x: (x[0] in (10, 2)) and (x[1] == 1), addrinf)
        addrinf.sort(lambda a,b: a[1] - a[0])
        addrinf = addrinf[0]
        sock = _socket.socket(addrinf[0], addrinf[1], addrinf[2])
        self.sock = _SSL.Connection(self.sslcontext, sock)
        addr = addrinf[4][0]
        port = ((port is None) and addrinf[4][1]) or port
        self.sock.connect((addr, port))
        self.buflst = list()

    def _addtobuf(self):
        newbuf = self.sock.read(65536)
        self.buflst.append(newbuf)
        return newbuf != ''

    def read(self, size):
        """Read 'size' bytes from remote."""
        bufsize = reduce(lambda a,b: a + len(b), self.buflst, 0)
        while (bufsize < size) and self._addtobuf():
            bufsize += len(self.buflst[-1])
        bufstr = self.buflst
        self.buflst = list()
        bufstr = ''.join(bufstr)
        self.buflst.append(bufstr[size:])
        return bufstr[0:size]

    def readline(self):
        foundnl = None
        while foundnl is None:
            try:
                foundnl = _buflistindex(self.buflst, '\n')
            except:
                if not self._addtobuf():
                    bufstr = self.buflst
                    self.buflst = list()
                    return ''.join(bufstr)
        bufindafter = foundnl[0] + 1
        strposafter = foundnl[1] + 1
        bufstr = self.buflst[0:strposafter]
        self.buflst[0:bufindafter] = [bufstr[-1][strposafter:]]
        bufstr[-1] = bufstr[-1][0:strposafter]
        bufstr = ''.join(bufstr)
        assert bufstr[-1] == '\n'
        return bufstr

    def send(self, data):
        self.sock.sendall(data)

    def shutdown(self):
        self.sock.shutdown()
