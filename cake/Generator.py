# CAKE - Key Addressed Crypto Encapsulation reference protocol implementation
# Copyright (C) 2003  Eric M. Hopper  <hopper@omnifarious.org>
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

from __future__ import generators

__copyright__ = intern(
    """CAKE - Key Addressed Crypto Encapsulation sample protocol implementation
Copyright (C) 2003  Eric M. Hopper  <hopper@omnifarious.org>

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

from cake.BinGenerators import Generate as _generate

Generator = _generate

def test():
    from cake.UnicastMessage import UnicastMessage
    import cake._testkeys as testkeys
    from cake.keystuff import KeyName
    from cake.Parser import Parser
    from cake.errors import VerificationError
    from cake.errors import SignatureError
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
    from cake.KeyAssertion import KeyAssertion
    from cake.AssertionMessage import AssertionMessage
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
