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
                 '_preferred_scheme', '_hints')
    def __init__(self, srckey, protocol, preferred_scheme = None, hints = None):
        self._srckey = _keystuff.asKeyName(srckey)
        self._protocol = long(protocol)
        self._preferred_scheme = preferred_scheme
        self._hints = hints
        self._hints = hints
        if (self._protocol < 0):
            raise TypeError('protocol must be an integer >= 0')
    def sendMessage(self, dstkey, msg, preferred_scheme = None, hints = None):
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
