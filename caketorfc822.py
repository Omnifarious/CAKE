# CAKE - Key Adressed Crypto Encapsulation reference protocol implementation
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

__copyright__ = intern(
    """CAKE - Key Adressed Crypto Encapsulation sample protocol implementation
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

__version__ = {
    'Rev': '$Rev$',
    'Date': '$Date$',
    'Author': '$Author$',
    'URL': '$URL$',
    'Id': '$Id$'
    }

import email
import email.MIMEBase
import email.MIMEText
import email.MIMEMultipart
import email.Generator
import email.Encoders
import email.Utils
_email = email
del email
_MIMEBase = _email.MIMEBase.MIMEBase
_MIMEText = _email.MIMEText.MIMEText
_MIMEMultipart = _email.MIMEMultipart.MIMEMultipart
_Generator = _email.Generator.Generator
_Encoders = _email.Encoders
_mutils = _email.Utils

import cake
import cake.db
import cake.nonsession
_cdb = cake.db
_encrypt = cake.nonsession.createFullMessage
del cake

import rfc3548 as _rfc3548

from StringIO import StringIO as _StringIO

class _XCGenerator(_Generator):
    _handle_message_x_cake = _Generator._handle_text
    _handle_application_x_cake = _Generator._handle_text

def cake_to_rfc822(smtp_from, smtp_to, msglist, date):
    containingmessage = _MIMEMultipart()
    containingmessage['From'] = _mutils.formataddr(('', smtp_from))
    containingmessage['To'] = _mutils.formataddr(('', smtp_to))
    containingmessage['Date'] = date
    containingmessage['Subject'] = "It's a CAKE message, the subject is inside."
    containingmessage['Message-ID'] = _mutils.make_msgid()
    blurb = _MIMEText("This is a CAKE encoded message.\n"\
                     "You need CAKE to read it.\n")
    blurb.set_charset('iso-8859-1')
    containingmessage.attach(blurb)
    for message in msglist:
        xcakemsg = _MIMEBase('application', 'x-cake')
        xcakemsg.set_payload(message)
        _Encoders.encode_base64(xcakemsg)
        containingmessage.attach(xcakemsg)
    os = _StringIO()
    gen = _XCGenerator(os, False)
    gen.flatten(containingmessage)
    os.write('\n')
    return os.getvalue()

def redo_addr(msg, name, cakeaddr):
    msgaddr = msg.get(name, None)
    if msgaddr is None:
        msg[name] = _mutils.formataddr(('', cakeaddr))
    else:
        del msg[name]
        msg[name] = _mutils.formataddr((_mutils.parseaddr(msgaddr)[0],
                                        cakeaddr))

def sendablemessage(smtp_from, fromk, smtp_to, tok, msg):
    redo_addr(msg, 'To',
              (_rfc3548.b2a_base32(_cdb.nameKey(tok)) + '@cakem.net').lower())
    redo_addr(msg, 'From',
              (_rfc3548.b2a_base32(_cdb.nameKey(fromk)) + '@cakem.net').lower())
    date = msg.get('Date', None)
    if date is None:
        msg['Date'] = date = _mutils.formatdate(localtime=True)
    if msg.get('Message-Id', None) is None:
        msg['Message-Id'] = _mutils.make_msgid('CAKE')
    msg = _encrypt(fromk, tok, msg.as_string())
    return cake_to_rfc822(smtp_from, smtp_to, [msg], date)
