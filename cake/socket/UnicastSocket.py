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

import cake.keystuff as _keystuff
from cake.UnicastMessage import UnicastMessage as _ckum

class UnicastSocket(object):
    __slots__ = ('__weakref__', '_srckey', '_protocol',
                 '_encrypted', '_hints')
    def __init__(self, srckey, protocol, encrypted = True,
                 transport_type = None):
        self._srckey = _keystuff.asKeyName(srckey)
        protocol = long(protocol)
        if protocol < 0:
            raise TypeError('protocol must be an integer >= 0')
        self._protocol = protocol
        self._encrypted = (encrypted and True) or False
        self._hints = (transport_type and {'transport_type': transport_type}) \
                      or None
    def setOptions(self, encrypted = True, transport_type = None, **kargs):
        self._encrypted = (encrypted and True) or False
        if transport_type is not None:
            kargs['transport_type'] = transport_type
        self._hints = kargs
    def getOptions(self):
        opts = (self._hints and self._hints.copy()) or {}
        opts['encrypted'] = encrypted
    def __getitem__(self, opt):
        if opt == 'encrypted':
            return self.encrypted
        else:
            return self._hints.get(opt)
    def __setitem__(self, opt, val):
        if opt == 'encrypted':
            self._encrypted = (val and True) or False
        else:
            if self._hints is None:
                self._hints = {opt: val}
            else:
                self._hints[opt] = val
    def __delitem__(self, opt):
        if opt == 'encrypted':
            raise KeyError("Cannot delete option 'encrypted'.")
        elif self._hints is not None:
            try:
                del self._hints[opt]
            except KeyError:
                pass
            if len(self._hints) <= 0:
                self._hints = None
    def __repr__(self):
        if self._hints is None:
            return '%s(%s, %d, encrypted = %r)' % (self.__class__.__name__,
                                                   self._srckey,
                                                   self._protocol,
                                                   self._encrypted)
        else:
            return '%s(%s, %d, encrypted = %r, %r)' % (self.__class__.__name__,
                                                       self._srckey,
                                                       self._protocol,
                                                       self._encrypted,
                                                       self._hints)
    def sendMessage(self, dstkey, msg):
        dstkey = _keystuff.asKeyName(dstkey)
        if preferred_scheme is None:
            preferred_scheme = self._preferred_scheme
        if self._hints is not None:
            if hints is not None:
                thints = self._hints.copy()
                thints.update(hints)
                hints = thints
            else:
                hints = self._hints
        if hints is None:
            hints = {}
        encrypt = hints.get('encrypted', True)
        ckmsg = _ckum(self._protocol, self._srckey, dstkey, '\0'*6, '\0'*6,
                      encrypted)
        ckmsg.msg = msg
        # Reset the message type as assigning a message can change it right now.
        ckmsg.msg_type = self._protocol
