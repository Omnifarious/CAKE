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

from cake.keystuff import KeyName as _KeyName
from .interface import DB as _DBinterface
from rawcrypto import pubkey as _pubkey
from itertools import dropwhile as _dropwhile

class DB(_DBinterface):
    """An in memory database that will also cache the results from a
    backing store database if one is passed in as an argument."""
    def __init__(self, backing_db=None, writethrough=False):
        self._backing_db = backing_db
        if writethrough and (backing_db is None):
            raise RuntimeError("If writethrough is enabled there must be a backing db.")
        self._writethrough = writethrough
        self._priv_keys = {}
        self._pub_keys = {}
        self._sessions = {}
        self._sessions_by_srcdst = {}
    def private_key_by_name(self, name):
        name = _KeyName(name)
        key = self._priv_keys.get(name)
        if (key is None) and (self._backing_db is not None):
            key = self._backing_db.private_key_by_name(name)
            tmp = self._writethrough
            self._writethrough = False
            self.save_key(key)
            self._writethrough = tmp
        if key is None:
            raise KeyError(name)
        return key
    def public_key_by_name(self, name):
        name = _KeyName(name)
        key = self._pub_keys.get(name)
        if (key is None) and (self._backing_db is not None):
            key = self._backing_db.private_key_by_name(name)
            tmp = self._writethrough
            self._writethrough = False
            self.save_key(key)
            self._writethrough = tmp
        if key is None:
            raise KeyError(name)
        return key
    def save_key(self, key):
        if self._writethrough:
            self._backing_db.save_key(key)
        if not isinstance(key, (_pubkey.PrivateKey, _pubkey.PublicKey)):
            raise TypeError("key must be a public or private key.")
        if isinstance(key, _pubkey.PrivateKey):
            pvk = key
            pbk = key.publicKey()
            name = _KeyName(pbk)
            self._priv_keys[name] = pvk
        else:
            pvk = None
            pbk = key
            name = _KeyName(pbk)
        self._pub_keys[name] = pbk
    def sessions_from_to(self, srcname, destname):
        srcname = _KeyName(srcname)
        destname = _KeyName(destname)
        partialkey = (srcname, destname)
        if self._backing_db is not None:
            backsessions = {(s.srckey, s.destkey, s.sessid): s for s in \
                                self._backing_db.sessions_from_to(*partialkey)}
        else:
            backsessions = {}
        empty = ()
        mysessions = {(s.srckey, s.destkey, s.sessid): s for s in \
                          self._sessions_by_srcdst.get(partialkey, empty)}
        tmp = self._writethrough
        self._writethrough = False
        for sesskey in backsessions:
            if sesskey not in self._sessions:
                self.update_session(backsessions[sesskey])
        self._writethrough = tmp
        backsessions.update(mysessions)
        sessions = backsessions
        return sorted(sessions.values(), key=lambda s: s.sessid, reverse=True)
    def session_by_key(self, srcname, destname, sessid):
        srcname = _KeyName(srcname)
        destname = _KeyName(destname)
        seskey = (srcname, destname, sessid)
        session = self._sessions.get(seskey, None)
        if (session is None) and (self._backing_db is not None):
            session = self._backing_db.session_by_key(*seskey)
            tmp = self._writethrough
            self._writethrough = False
            self.update_session(session)
            self._writethrough = tmp
        if session is None:
            raise KeyError(seskey)
        return session
    def update_session(self, session):
        sessid = session.sessid
        key = (session.srckey, session.destkey, sessid)
        oldsess = self._sessions.get(key)
        if oldsess is not session:
            sesslst = self._sessions_by_srcdst.setdefault(key[:2], [])
            if oldsess is not None:
                sesslst.remove(oldsess)
            self._sessions[key] = session
            sesslst.append(session)
        if self._writethrough and self._backing_db:
            self._backing_db.update_session(session)
    def forget_session(self, srcname, destname, sessid):
        key = (_KeyName(srcname), _KeyName(destname), sessid)
        oldsess = self._sessions.get(key)
        if oldsess is not None:
            partialkey = key[:2]
            sesslst = self._sessions_by_srcdst[partialkey]
            sesslst.remove(oldsess)
            del self._sessions[key]
            if len(sesslst) <= 0:
                del self._sessions_by_srcdst[partialkey]
        if self._writethrough and self._backing_db:
            self._backing_db.forget_session(*key)
