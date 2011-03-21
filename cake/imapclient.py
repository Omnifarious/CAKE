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

import re as _re

_splitter = _re.compile('^(\\([^)]*\\))\s+'
                        '"((?:(?:[^"])|(?:\\\\"))*)"'
                        '\s+"((?:(?:[^"])|(?:\\\\"))*)"$')
_remove_escape = _re.compile('\\\\(.)')

def parseList(boxlist):
    for box in boxlist:
        m = _splitter.match(box)
        groups = list(m.groups())
        groups[2] = _remove_escape.sub('\\1', groups[2])
        yield tuple(groups)

def createCakeBox(imap):
    boxdict = dict()
    for i in parseList(imap.list()[1]):
        boxdict[i[2]] = (i[1], i[0])
    inbox = boxdict['INBOX']
    cakeboxname = 'INBOX' + inbox[0] + 'cake'
    incakeboxname = cakeboxname + inbox[0] + 'in'
    outcakeboxname = cakeboxname + inbox[0] + 'out'
    if boxdict.get(cakeboxname) is None:
        imap.create(cakeboxname)
        imap.create(incakeboxname)
        imap.create(outcakeboxname)
    else:
        if boxdict.get(incakeboxname) is None:
            imap.create(incakeboxname)
        if boxdict.get(outcakeboxname) is None:
            imap.create(outcakeboxname)
    imap.subscribe(cakeboxname)
    imap.subscribe(incakeboxname)
    imap.subscribe(outcakeboxname)
    return (cakeboxname, incakeboxname, outcakeboxname)

_findcake = _re.compile('^\s*(\S+)\s+.*\\(\s*BODYSTRUCTURE\s.*\\(\s*"(?:message|application)"\s+"x-cake"\s')

def lookForCake(imap):
    imap.select('INBOX')
    searchresult = imap.search(None, 'OR', 'OR',
                               'OR', 'SUBJECT', '"cake"',
                               'HEADER', '"Content-Type"', '"multipart"',
                               'HEADER', '"Content-Type"', '"message/x-cake"',
                               'HEADER', '"Content-Type"', '"application/x-cake"')
    searchresult = searchresult[1][0].split()
    if len(searchresult) <= 0:
        return searchresult
    msgdata = imap.fetch(','.join(searchresult), '(BODYSTRUCTURE)')
    searchresult = []
    for msg in msgdata[1]:
        match = _findcake.search(msg)
        if match is not None:
            searchresult.append(match.group(1))
    return searchresult

def extractCake(msgstr):
    import email.Parser
    import rfc3548
    from . import nonsession
    decrypt = cake.nonsession.deconstructFullMessage
    parser = email.Parser.Parser()
    msg = parser.parsestr(msgstr)
    cakemsg = []
    cakeappl = []
    for part in msg.walk():
        ct = part.get_content_type()
        if (ct == "message/x-cake") or (ct == "message/cake"):
            cakemsg.append(part)
        elif (ct == "application/x-cake") or (ct == "application/cake"):
            cakeappl.append(part)
    for i in xrange(0, len(cakemsg)):
        msg = cakemsg[i].get_payload()[0]
        assert msg.get_content_type() == "text/plain"
        cakemsg[i] = rfc3548.a2b_base64(msg.get_payload())
    cakeappl = map(lambda x: x.get_payload(decode=True), cakeappl)
    cakemsg.extend(cakeappl)
    cakeappl = None
##    print cakemsg
    cakemsg = map(lambda x: decrypt(x), cakemsg)
    return cakemsg

def moveCake(imap, delete=0):
    parent, inbox, outbox = createCakeBox(imap)
    msgset = lookForCake(imap)
    for msgid in msgset:
        msgget = imap.fetch(msgid, "(BODY[])")
        for cmsg in extractCake(msgget[1][0][1]):
            imap.append(inbox, None, None, cmsg[2])
    if delete and (len(msgset) > 0):
        imap.store(','.join(msgset), '+FLAGS.SILENT', '(\\Deleted)')
        return msgset

