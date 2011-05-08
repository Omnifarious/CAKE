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

import unittest
from rawcrypto import rsapubkey
from binascii import unhexlify as dehex
from cake.keystuff import KeyName
from cake import session
from cake.db.memory import DB as MemDB
import sys

class DBTestMixin(object):
    """This is a mixin so individual tests can be made for specific DB
    types while requiring that all DB types still support the basic
    operations appropriately."""

    def setUp(self):
        self.k1_p = dehex('0c97dc2210b1c344d71603aa11b4'
                          'd0be647bae15984bf6449137e2915f')
        self.k1_q = dehex('0f4b43ffd4efb8d0656f54dc7811'
                          'f08310b50d1bc8a2a545aa5081727b')
        self.k1 = rsapubkey.PrivateKey(self.k1_p, self.k1_q)
        self.k2_p = dehex('08147ceb1de863786bf76e1cc188'
                          '2d4ab42699907d30af0c2acbf7271d')
        self.k2_q = dehex('0ca8aecd556111fa24c20da47b09'
                          '7276c9cef2f3db4f79c53b01db3f69')
        self.k2 = rsapubkey.PrivateKey(self.k2_p, self.k2_q)

    def test_save_private(self):
        k1_name = KeyName(self.k1)
        with self.assertRaises(KeyError):
            self.db.private_key_by_name(k1_name)
        with self.assertRaises(KeyError):
            self.db.public_key_by_name(k1_name)
        self.db.save_key(self.k1)
        self.k1 = None
        saved_k1 = self.db.private_key_by_name(k1_name)
        self.assertEqual(KeyName(saved_k1), k1_name)
        saved_k1 = self.db.public_key_by_name(k1_name)
        self.assertEqual(KeyName(saved_k1), k1_name)

    def test_save_public(self):
        k1_name = KeyName(self.k1)
        with self.assertRaises(KeyError):
            self.db.private_key_by_name(k1_name)
        with self.assertRaises(KeyError):
            self.db.public_key_by_name(k1_name)
        self.db.save_key(self.k1.publicKey())
        self.k1 = None
        with self.assertRaises(KeyError):
            self.db.private_key_by_name(k1_name)
        saved_k1 = self.db.public_key_by_name(k1_name)
        self.assertEqual(KeyName(saved_k1), k1_name)

    def check_restored_session(self, orig, fromdb):
        if orig is fromdb:
            return
        self.assertEqual(orig.srckey, fromdb.srckey)
        self.assertEqual(orig.destkey, fromdb.destkey)
        self.assertEqual(orig.sessid, fromdb.sessid)
        self.assertEqual(orig.localkey, fromdb.localkey)
        self.assertEqual(orig.xenokey, fromdb.xenokey)
        self.assertTupleEqal(orig.keydata, fromdb.keydata)
        fromdb_range = fromdb.iterRanges()
        dbrange = None
        for cur_range in orig.iterRanges():
            while (dbrange is None) or (cur_range.start < dbrange.start):
                try:
                    dbrange = fromdb.next()
                except StopIteration as e:
                    self.fail("The used ranges in the DB are not a superset.")
            if cur_range.end > dbrange.end:
                self.fail("The used ranges in the DB are not a superset.")

    def test_save_session(self):
        k1_name = KeyName(self.k1)
        k2_name = KeyName(self.k2)
        sess1 = session.Session(k1_name, k2_name, True, 0,
                                session.SymKeyData(enc_key=b'\0'*256,
                                                   enc_nonce=b'\1'*128,
                                                   hmac_key=b'\2'*128))
        sess1key = (sess1.srckey, sess1.destkey, sess1.sessid)
        with self.assertRaises(KeyError):
            self.db.session_by_key(*sess1key)
        self.assertEqual(tuple(self.db.sessions_from_to(*(sess1key[:2]))), ())
        self.db.update_session(sess1)
        result = self.db.session_by_key(*sess1key)
        self.check_restored_session(sess1, result)
        result = tuple(self.db.sessions_from_to(*(sess1key[:2])))
        self.assertEqual(len(result), 1)
        self.check_restored_session(sess1, result[0])

        sess2 = session.Session(k2_name, k1_name, False, 2,
                                session.SymKeyData(enc_key=b'\3'*256,
                                                   enc_nonce=b'\4'*128,
                                                   hmac_key=b'\5'*128))
        sess2key = (sess2.srckey, sess2.destkey, sess2.sessid)
        with self.assertRaises(KeyError):
            self.db.session_by_key(*sess2key)
        self.assertEqual(tuple(self.db.sessions_from_to(*(sess2key[:2]))), ())
        self.db.update_session(sess2)
        result = self.db.session_by_key(*sess2key)
        self.check_restored_session(sess2, result)
        result = tuple(self.db.sessions_from_to(*(sess2key[:2])))
        self.assertEqual(len(result), 1)
        self.check_restored_session(sess2, result[0])

        sess3 = session.Session(k1_name, k2_name, True, 3,
                                session.SymKeyData(enc_key=b'\6'*256,
                                                   enc_nonce=b'\7'*128,
                                                   hmac_key=b'\010'*128))
        sess3key = (sess3.srckey, sess3.destkey, sess3.sessid)
        with self.assertRaises(KeyError):
            self.db.session_by_key(*sess3key)
        self.db.update_session(sess3)
        result = self.db.session_by_key(*sess3key)
        self.check_restored_session(sess3, result)
        result = tuple(self.db.sessions_from_to(*(sess3key[:2])))
        self.assertEqual(len(result), 2)
        self.assertEqual(result.count(sess3), 1)
        result = result[result.index(sess3)]
        self.check_restored_session(sess3, result)

        self.db.forget_session(*sess1key)
        with self.assertRaises(KeyError):
            self.db.session_by_key(*sess1key)
        result = tuple(self.db.sessions_from_to(*(sess1key[:2])))
        self.assertEqual(len(result), 1)
        self.assertNotIn(sess1, result)

        self.db.forget_session(*sess2key)
        with self.assertRaises(KeyError):
            self.db.session_by_key(*sess2key)
        self.assertEqual(tuple(self.db.sessions_from_to(*(sess2key[:2]))), ())

class TestMemoryDB(DBTestMixin, unittest.TestCase):
    def setUp(self):
        super(TestMemoryDB, self).setUp()
        self.db = MemDB()
