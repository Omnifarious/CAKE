# CAKE - Key Adressed Crypto Encapsulation reference protocol implementation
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
    """CAKE - Key Adressed Crypto Encapsulation sample protocol implementation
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

import rfc3548
import cake.db
import time
import cake.KeyAssertion
import cake.LocationAssertion
import cake.AssertionMessage
import cake.CAKENIPMessage
import cake.UnicastMessage
from cake.Generator import Generator as gen
from cake.Parser import Parser as parser

k1n = rfc3548.a2b_base32('2BS2C2HOG62754DFYSMTNMNVFCZA7YQXRPRXNIOF67LNBZNZAK3A')
k2n = rfc3548.a2b_base32('F7MPV4BC3PIDN2IW3DKEDY5VYRCFY4ELDJIX5EF2IBRCYECU2JVQ')

k1 = cake.db.privateKey(k1n)
k2 = cake.db.privateKey(k2n)

# 3652425 = (365 + 1/4 - 1/100 + 1/400) * 1000 * 10
# i.e. Number of days in a year * 1000 * 10.
# 6L * 24L * 60L = number of seconds in a day / 10
# year = (days in year * 1000 * 10) * (seconds in a day / 10)
# year = 1000 * (days in year) * (seconds in a day)
# year = milliseconds in a year
year = 3652425L * 6L * 24L * 60L

ka1 = cake.KeyAssertion.KeyAssertion((time.time() * 1000L) + 30 * year, k1)
kam11 = cake.AssertionMessage.AssertionMessage(0, k1n, long(time.time() * 1000L) - year // 6, long(time.time() * 1000L) + 2 * year)
kam11.msg = ka1
kam12 = cake.AssertionMessage.AssertionMessage(0, k2n, long(time.time() * 1000L) - year // 6, long(time.time() * 1000L) + 2 * year)
kam12.msg = ka1

kaml = cake.AssertionMessage.AssertionMessage(0, k1n, long(time.time() * 1000L) - 1000L * 10L * 60L, long(time.time() * 1000L) + year // 6)
kaml.msg = cake.LocationAssertion.LocationAssertion('mailto:hopper@omnifarious.org')

ka2 = cake.KeyAssertion.KeyAssertion((time.time() * 1000L) + 30 * year, k2)
kam22 = cake.AssertionMessage.AssertionMessage(0, k2n, long(time.time() * 1000L) - year // 6, long(time.time() * 1000L) + 2 * year)
kam22.msg = ka2
kam21 = cake.AssertionMessage.AssertionMessage(0, k1n, long(time.time() * 1000L) - year // 6, long(time.time() * 1000L) + 2 * year)
kam21.msg = ka2

q1 = cake.CAKENIPMessage.CAKENIPRequest(k1n, True, (), ())
q2 = cake.CAKENIPMessage.CAKENIPRequest(k1n, False, (0L, 1L), (k2n,))

cnpmb = cake.CAKENIPMessage.CAKENIPMessage()
cnpmb.questions = (q1, q2)
cnpmb.publicanswers = (kam11, kam22, kaml)
cnpmb.privateanswers = (kam12, kam21)
cnpm = cake.UnicastMessage.UnicastMessage(0, k1n, k2n, '\0'*6)
cnpm.msg = cnpmb

testm = cake.UnicastMessage.UnicastMessage(25, k1n, k2n, '\0'*6)
testm.msg = 'This is just a test message.'

s = ''.join(gen(cnpm))
s2 = ''.join(gen(testm))
m = parser().parseStr(s)
