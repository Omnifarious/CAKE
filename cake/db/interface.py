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

class DB(object):
    def private_key_by_name(self, name):
        """Fetch the private key with the given name."""
        raise NotImplementedError("Abstract class.")
    def public_key_by_name(self, name):
        """Fetch the public key with the given name."""
        raise NotImplementedError("Abstract class.")
    def save_key(self, key):
        """Saves a key. If it's a private key, also saves the
        associated public key."""
        raise NotImplementedError("Abstract class.")
    def sessions_from_to(self, srcname, destname):
        """Fetch all current sessions from src key name to dest key name."""
        raise NotImplementedError("Abstract class.")
    def session_by_key(self, srcname, destname, sessid):
        """Given the source name, destination name, and session id,
        fetch the session that uniquely matches (there will be at most
        one), if any."""
        raise NotImplementedError("Abstract class.")
    def update_session(self, session):
        """Given a session, stuff it into the database."""
        raise NotImplementedError("Abstract class.")
    def forget_session(self, srcname, destname, sessid):
        """Remove a given session from the database."""
        raise NotImplementedError("Abstract class.")
    def transport_endpoints_by_dest(self, destname):
        """Given a destination name, retrieve a list of endpoints
        using various network layers that can be used to reach that
        destination."""
        raise NotImplementedError("Abstract class.")
    def add_endpoint(self, endpoint):
        """Add a transport endpoint to the database."""
        raise NotImplementedError("Abstract class.")
