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

import cake.db as _cdb
from cake.CAKENIPMessage import CAKENIPRequest
from cake.Parser import Parser
import time

import urlparse
if 'mailto' not in urlparse.uses_query:
    urlparse.uses_query.append('mailto')

def best822Address(cakeaddrs):
    "Given a list of CAKE key names, return the mailto: URL that will reach\n"\
    "as many of them as possible."
    addrmap = {}
    now = long(time.time() * 1000L)
    prvkeynames = _cdb.fetchPrivateKeyNames()
    for addr in cakeaddrs:
        qryres = _cdb.fetchAsserts(CAKENIPRequest(addr, False,
                                                  asserttypes = (1,),
                                                  relevantkeys = ([addr] + \
                                                                  prvkeynames)))
        for fname in qryres:
            am = Parser().parseStr(file(fname, 'r').read())
            if (now >= am.expiretime):
                continue
            if (now < am.starttime):
                continue
            url = urlparse.urlparse(am.msg.url)
            if (url[0] != 'mailto'):
                continue
            if addrmap.has_key(url[2]):
                maildat = addrmap[url[2]]
                if (not maildat.has_key(addr)) or \
                   (maildat[addr][0] < am.starttime):
                    maildat[addr] = (am.starttime, am.msg.url)
            else:
                addrmap[url[2]] = {addr : (am.starttime, am.msg.url)}
    addrlist = map(lambda x, m=addrmap: (x, len(m[x])), addrmap)
    addrlist.sort(lambda x,y: -cmp(x[1], y[1]))
    addr = addrlist[0][0]
    addrlist = addrmap[addr].values()
    addrlist.sort(lambda x,y: -cmp(x[0], y[0]))
    return addrlist[0][1]
