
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

def sendablemessage(smtp_from, fromk, smtp_to, tok, msg):
    del msg['To']
    del msg['From']
    del msg['Date']
    del msg['Message-Id']
    msg['To'] = _mutils.formataddr(('', _rfc3548.b2a_base32(_cdb.nameKey(tok)).lower() + '@cakem.net'))
    msg['From'] = _mutils.formataddr(('', _rfc3548.b2a_base32(_cdb.nameKey(fromk)).lower() + '@cakem.net'))
    date = _mutils.formatdate(localtime=True)
    msg['Date'] = date
    msg['Message-Id'] = _mutils.make_msgid('CAKE')
    msg = _encrypt(fromk, tok, msg.as_string())
    return cake_to_rfc822(smtp_from, smtp_to, [msg], date)
