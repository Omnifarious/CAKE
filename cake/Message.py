__version__ = {
    'Rev': '$Rev$',
    'Date': '$Date$',
    'Author': '$Author$',
    'URL': '$URL$',
    'Id': '$Id$'
    }

class Message(object):
    __slots__ = ('protocol', 'encrypted', 'msg_class', 'msg_type')
    CLS_UNICAST = 0
    CLS_ASSERT = 1
    CLS_SESSION = 2
    CLS_MULTICAST = 3
    CLS_EXPERIMENTAL = 7
    classcode = {}

    def __init__(self, msg_type, encrypted=True, protocol=1):
        self.protocol = protocol
        self.msg_type = msg_type
        self.encrypted = encrypted

    msg_class = property(lambda x: None, None, None,
                         "The class of a message.  None, or some member of "\
                         "classcode.keys()")

    def __repr__(self):
        return '<CAKE Message [ protocol = %d, msg_class = %s, '\
               'encrypted = %s, msg_type = %d ]>' % \
               (self.protocol,
                ((self.msg_class is not None) and \
                 Message.classcode[self.msg_class]) or None,
                (self.encrypted and 'True') or 'False',
                self.msg_type)
    def __str__(self):
        return self.__repr__()

def _initMessage():
    for tmp in Message.__dict__.items():
        if tmp[0][0:4] == 'CLS_':
            Message.classcode[tmp[1]] = tmp[0]

_initMessage()
