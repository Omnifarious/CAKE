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
import time as _time
from email.MIMEMultipart import MIMEMultipart as _eMMessage
from email.MIMEMessage import MIMEMessage as _eMsgMessage
from email.MIMEBase import MIMEBase as _eMBase
from email.MIMEText import MIMEText as _eMText
import email.Utils as _eUtils
import email.Encoders as _eEncoders
from cake.CAKENIPMessage import CAKENIPRequest as _CAKENIPRequest
from cake.Parser import Parser as _Parser
from cake.Message import Message as _cMessage
from cake.UnicastMessage import UnicastMessage as _UnicastMessage
from cake.MailMessage import MailMessage as _cMailMessage
from cake.Generator import Generator as _ckgen

import urlparse as _urlparse
if 'mailto' not in _urlparse.uses_query:
    _urlparse.uses_query.append('mailto')

def best822Address(cakeaddrs, now = None):
    "Given a list of CAKE key names, return the mailto: URL that will reach\n"\
    "as many of them as possible."
    addrmap = {}
    now = now or long(_time.time() * 1000L)
    prvkeynames = _cdb.fetchPrivateKeyNames()
    for addr in cakeaddrs:
        qryres = _cdb.fetchAsserts(
            _CAKENIPRequest(addr, False, asserttypes = (1,),
                            relevantkeys = ([addr] + prvkeynames))
            )
        for fname in qryres:
            am = _Parser().parseStr(file(fname, 'r').read())
            if (now >= am.expiretime):
                continue
            if (now < am.starttime):
                continue
            url = _urlparse.urlparse(am.msg.url)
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

def pureCAKEMessage(msglist, smtp_from, smtp_to = None):
    msglist = tuple(msglist)
    cakefrom = None
    tolist = []
    mailmsg = None
    for msg in msglist:
        if not isinstance(msg, _cMessage):
            raise TypeError("msglist must be a list of %r" % _cMessage)
        else:
            cakefrom = cakefrom or msg.srcname
            if cakefrom != msg.srcname:
                raise TypeError("All messages in msglist must be from same CAKE name.")
        if isinstance(msg, _UnicastMessage):
            tolist.append(msg.destname)
            mailmsg = mailmsg or ((msg.msg_type == 25) and msg)
    if len(tolist) < 1:
        raise TypeError("At least one message in msglist must be of type %r" %\
                        _UnicastMessage)
    date = None
    if mailmsg:
        if isinstance(mailmsg.msg, _cMailMessage):
            mailmsg = mailmsg.msg.mailmsg
        else:
            mailmsg = _cMailMessage(mailmsg.msg).mailmsg
        date = mailmsg.get('Date')
    date = date or _eUtils.formatdate(localtime = True)
    smtp_to = smtp_to or _urlparse.urlparse(best822Address(tolist))[2]
    cakemessages = _eMMessage()
    for msg in msglist:
        xcakemsg = _eMBase('application', 'x-cake')
        xcakemsg.set_payload(''.join(_ckgen(msg)))
        _eEncoders.encode_base64(xcakemsg)
        cakemessages.attach(xcakemsg)
    blurb = _eMText("This is a CAKE message.  You need CAKE to read it.\n"
                    "You can download CAKE for free at http://www.cakem.net/\n",
                    _charset = 'iso-8859-1')
    blurb.set_charset("iso-8859-1")
    containingmessage = _eMMessage()
    containingmessage.attach(blurb)
    containingmessage.attach(cakemessages)
    containingmessage['From'] = _eUtils.formataddr(('', smtp_from))
    containingmessage['To'] = _eUtils.formataddr(('', smtp_to))
    containingmessage['Date'] = date
    containingmessage['Subject'] = "It's a CAKE message, the subject is inside."
    containingmessage['Message-ID'] = _eUtils.make_msgid()
    return containingmessage

def partialCAKEMessage(msglist, smtp_from, smtp_to, mailmsg = None):
    msglist = tuple(msglist)
    cakefrom = None
    for msg in msglist:
        if not isinstance(msg, _cMessage):
            raise TypeError("msglist must be a list of %r" % _cMessage)
        else:
            cakefrom = cakefrom or msg.srcname
            if cakefrom != msg.srcname:
                raise TypeError("All messages in msglist must be from same "\
                                "CAKE name.")
        if (not mailmsg) and isinstance(msg, _UnicastMessage):
            mailmsg = mailmsg or ((msg.msg_type == 25) and msg.msg)
    if not mailmsg:
        raise TypeError("I was passed no mail message and none of the "\
                        "messages in the message list are mail "\
                        "messages." % _UnicastMessage)
    if isinstance(mailmsg, str):
        mailmsg = _cMailMessage(mailmsg)
    if isinstance(mailmsg, _cMailMessage):
        mailmsg = mailmsg.mailmsg
    containingmessage = _eMMessage()
    containingmessage['From'] = _eUtils.formataddr(('', smtp_from))
    containingmessage['To'] = _eUtils.formataddr(('', smtp_to))
    containingmessage['Date'] = mailmsg.get('Date',
                                           _eUtils.formatdate(localtime = True))
    containingmessage['Message-ID'] = mailmsg.get('Message-ID',
                                                 _eUtils.make_msgid())
    containingmessage['Subject'] = mailmsg.get('Subject',
                                              'A clear CAKE message.')
    containingmessage.attach(_eMText(
        "This is a message sent by someone using CAKE.  Using CAKE prevents\n"\
        "forged email and spam, but both sides have to use it in order for\n"\
        "it to work.  Please consider using CAKE yourself, it's freely\n"\
        "downloadable from http://www.cakem.net/\n",
        _charset='iso-8859-1'))
    containingmessage.attach(_eMsgMessage(mailmsg))
    cakemessages = _eMMessage()
    for msg in msglist:
        xcakemsg = _eMBase('application', 'x-cake')
        xcakemsg.set_payload(''.join(_ckgen(msg)))
        _eEncoders.encode_base64(xcakemsg)
        cakemessages.attach(xcakemsg)
    containingmessage.attach(cakemessages)
    return containingmessage
