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

__version__ = '$Rev$'[6:-2]
__date__ = '$Date$'[7:-2]
__author__ = '$Author$'[9:-2]
__verinfo__ = {
    'URL': '$URL$',
    'Id': '$Id$'
    }

from cake.UnicastMessage import UnicastMessage as _um

class TransportError(Exception):
    def __init__(self, *args):
        Exception.__init__(self, *args)

class OutgoingTransport(object):
    """This is just the definition of what the the interface for Transport is
supposed to look like.  I know this is hardly necessary in the Python
world, but I come from C++, and this sort of excessive formalism with
regards to types makes me feel all warm and fuzzy inside."""
    def __init__(self, desturl, hints = None):
        """For now, this doesn't do much besides document what arguments
all Transport contructors are supposed to take.

        desturl -> The destination url for this transport.
        hints -> The hints (excepted to be a dictionary) that were
                 passed in from the socket layer."""
        pass
    def updateHints(self, hints):
        """Update the hints with the new hints dictionary.  You can unset hints
by setting their value to None in the dictionary."""
        pass
    def getHints(self):
        """Return a dictionary containing all hints this object supports that
are  set."""
    def sendUnicastMessage(self, msg):
        pass
    def flush(self):
        pass
