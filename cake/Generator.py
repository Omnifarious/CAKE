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

from .BinGenerators import Generate as _generate

Generator = _generate

def test():
    from .UnicastMessage import UnicastMessage
    import cake._testkeys as testkeys
    from .keystuff import KeyName
    from .Parser import Parser
    from .errors import VerificationError
    from .errors import SignatureError
    m = UnicastMessage(0, testkeys.privkeyname, testkeys.pubkeyname,
                       '123456')
    teststr = "This is just a short little ditty."
    m.addMessage(teststr)
    s = ''.join(Generator(m))
    assert s.find(teststr) == -1
    p = Parser()
    m2 = p.parseStr(s)
    assert m.msg_type == m2.msg_type
    assert ''.join(m.getMessage()) == ''.join(m2.getMessage())
    assert ''.join(m2.getMessage()) == teststr
    assert m.msg_class == m2.msg_class
    assert m.srcname == m2.srcname
    assert m.destname == m2.destname
    assert m.srccookie == m2.srccookie
    assert m.destcookie == m2.destcookie
    s2 = s[0:120] + '0' + s[121:]
    try:
        m2 = p.parseStr(s2)
    except VerificationError, e:
        p = Parser()
        pass
    s2 = s[0:395] + '0' + s[396:]
    try:
        m2 = p.parseStr(s2)
    except SignatureError, e:
        p = Parser()
    # Finish UnicastMessage
    from .KeyAssertion import KeyAssertion
    from .AssertionMessage import AssertionMessage
    import time
    now = long(time.time() * 1000L)
    ka = KeyAssertion(now + (30L * 366 * 24 * 60 * 60 * 1000), testkeys.pubkey)
    m = AssertionMessage(ka.getAssertionType(), testkeys.privkeyname,
                         now, now + (366L * 24 * 60 * 60 * 1000))
    m.msg = ka
    s = ''.join(list(Generator(m)))
    p = Parser()
    m2 = p.parseStr(s)
    assert m.msg_type == m2.msg_type
    assert m.msg_class == m2.msg_class
    assert m.assertername == m2.assertername
    assert m.starttime == m2.starttime
    assert m.expiretime == m2.expiretime
    assert m.msg.dropdead == m2.msg.dropdead
    assert KeyName(m.msg.key) == KeyName(m2.msg.key)
    s2 = s[0:120] + '0' + s[121:]
    try:
        m2 = p.parseStr(s2)
    except SignatureError, e:
        p = Parser()
    return 0

if __name__ == "__main__":
    raise SystemExit(test())
