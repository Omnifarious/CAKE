from __future__ import generators

__version__ = {
    'Rev': '$Rev$',
    'Date': '$Date$',
    'Author': '$Author$',
    'URL': '$URL$',
    'Id': '$Id$'
    }

from Message import Message as _Message
import types as _types

class UnicastMessage(_Message):
    __slots__ = ('srcname', 'destname', 'srccookie', 'destcookie',
                 '_msglist', '_hasgen', '_neednew')
    def __init__(self, msg_type,
                 srcname, destname,
                 srccookie, destcookie='\0'*6, encrypted=True):
        _Message.__init__(self, msg_type, encrypted=encrypted)
        self.srcname = srcname
        self.destname = destname
        self.srccookie = srccookie
        self.destcookie = destcookie
        self._msglist = []
        self._neednew = False
        self._hasgen = False

    msg_class = property(lambda x: _Message.CLS_UNICAST, None, None,
                         _Message.msg_class.__doc__)

    def addMessage(self, msg):
        if not ((msg.__class__ is _types.GeneratorType) or \
                (msg.__class__ is _types.StringType)):
            raise TypeError("msg must be a generator of strings, or a string.")
        else:
            if self._neednew:
                self._msglist = self._msglist[:]
                self._neednew = False
            if msg.__class__ is _types.GeneratorType:
                self._hasgen = True
            self._msglist.append(msg)
    def getMessage(self):
        msglist = self._msglist
        if self._hasgen:
            self._msglist = []
            self._neednew = False
            self._hasgen = False
        else:
            self._neednew = True
        for m in msglist:
            assert ((m.__class__ is _types.GeneratorType) or \
                    (m.__class__ is _types.StringType))
            if m.__class__ is _types.GeneratorType:
                for s in m:
                    yield s
            else:
                yield m
    def __repr__(self):
        msgrepr = _Message.__repr__(self)
        myrepr = '<CAKE UnicastMessage [ %s, %s ]>'
        if self._hasgen:
            return myrepr % (msgrepr, '<message data>')
        else:
            msgdata = ''.join(self.getMessage())
            if len(msgdata) > 300:
                msgdata = "msg = [%s ...]" % repr(msgdata[0:300])
            else:
                msgdata = "msg = [%s]" % repr(msgdata)
            return myrepr % (msgrepr, msgdata)
        assert 0
