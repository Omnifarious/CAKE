
__version__ = {
    'Rev': '$Rev$',
    'Date': '$Date$',
    'Author': '$Author$',
    'URL': '$URL$',
    'Id': '$Id$'
    }

import email as _email
from _email.MIMEBase import MIMEBase as _MIMEBase
from _email.MIMEText import MIMEText as _MIMEText
from _email.MIMEMultipart import MIMEMultipart as _MIMEMultipart
from _email.Generator import Generator as _Generator
import _email.Utils as _mutils
import _email.Encoders as _Encoders
from StringIO import StringIO as _StringIO

class _XCGenerator(_Generator):
    _handle_message_x_cake = _Generator._handle_text

def cake_to_rfc822(smtp_from, smtp_to, msglist, date):
    containingmessage = _MIMEMultipart()
    containingmessage['From'] = smtp_from
    containingmessage['To'] = smtp_to
    containingmessage['Date'] = date
    containingmessage['Subject'] = "It's a CAKE message, the subject is inside."
    containingmessage['Message-ID'] = _mutils.make_msgid()
    blurb = MIMEText("This is a CAKE encoded message.\n"\
                     "You need CAKE to read it.\n")
    blurb.set_charset('iso-8859-1')
    containingmessage.attach(blurb)
    for message in msglist:
        xcakemsg = _MIMEBase('message', 'x-cake')
        xcakemsg.set_payload(message)
        _Encoders.encode_base64(xcakemsg)
        containingmessage.attach(xcakemsg)
    os = _StringIO()
    gen = _XCGenerator(os, False)
    gen.flatten(containingmessage)
    os.write('\n')
    return os.getvalue()
