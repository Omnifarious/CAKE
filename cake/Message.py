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

    def __init__(self, msg_class, msg_type, encrypted=True, protocol=0):
        self.protocol = protocol
        self.msg_class = msg_class
        self.msg_type = msg_type
        self.encrypted = encrypted
    def __repr__(self):
        return '<CAKE Message [ protocol = %d, msg_class = %s, '\
               'encrypted = %s, msg_type = %d ]>' % \
               (self.protocol, Message.classcode[self.msg_class], \
                (self.encrypted and 'True') or 'False', self.msg_type)
    def __str__(self):
        return self.__repr__()

def _initMessage():
    for tmp in Message.__dict__.items():
        if tmp[0][0:4] == 'CLS_':
            Message.classcode[tmp[1]] = tmp[0]

_initMessage()
