__version__ = '$Rev$'
__date__ = '$Date$'
__author__ = '$Author$'
__verinfo__ = {
    'URL': '$URL$',
    'Id': '$Id$'
    }

from Message import Message as _Message
from Assertion import Assertion as _Assertion
from cakeutils import fullname
import cake.db as _db
import time as _time
import rfc3548

class AssertionMessage(_Message):
    "A message that's for anybody who gets it.  The message represents an\n"
    "assertion signed by one or more keys."
    __slots__ = ('_assertername', '_starttime', '_expiretime', '_msg')
    def __init__(self, msg_type, assertername, starttime, expiretime):
        _Message.__init__(self, msg_type, encrypted = False)
        self.assertername = assertername
        self.starttime = starttime
        self.expiretime = expiretime
        self._msg = None

    def setMessage(self, msg):
        "Set the message that the asserting is attesting to the truth of."
        if msg is None:
            self._msg = None
        elif isinstance(msg, _Assertion):
            self._msg = msg
            if msg.getAssertionType() is not None:
                self.msg_type = msg.getAssertionType()
        elif not isinstance(msg, str):
            try:
                msg = ''.join(iter(msg))
            except:
                raise TypeError("msg must be of one of these types: " + \
                                fullname(_Assertion) + \
                                " string, or an iterable container of strings.")
        self._msg = msg
    def getMessage(self):
        return self._msg
    def setAsserterName(self, assertername):
        if (not isinstance(assertername, str)) or (len(assertername) != 32):
            raise TypeError("assertername must be a 32 character string.")
        self._assertername = assertername
    def setStartTime(self, starttime):
        if (not (isinstance(starttime, int) or isinstance(starttime, long))) \
           or (starttime < 0) or (starttime >= 2**64):
            raise TypeError("starttime must be a positive integer number of "\
                            "milliseconds since January 1, 1970 00:00 UTC "\
                            "less than 18446744073709551616 (2**64)")
        self._starttime = starttime
    def setExpireTime(self, expiretime):
        if (not (isinstance(expiretime, int) or isinstance(expiretime, long))) \
           or (expiretime < 0) or (expiretime >= 2**64):
            raise TypeError("expiretime must be a positive integer number of "\
                            "milliseconds since January 1, 1970 00:00 UTC "\
                            "less than 18446744073709551616 (2**64)")
        self._expiretime = expiretime
    def getKeyNamesAbout(self):
        "Get a tuple of keys this assertion is saying something about."
        if isinstance(self.msg, str):
            return ()
        else:
            return self.msg.getKeyNamesAbout()
    def __repr__(self):
        msgrepr = _Message.__repr__(self)
        return "<CAKE AssertionMessage [ %s, '%s', %s -> %s, %s ]>" % \
                     (msgrepr,
                      rfc3548.b2a_base32(self.assertername),
                      _time.ctime(self._starttime / 1000.0),
                      _time.ctime(self._expiretime / 1000.0),
                      repr(self._msg and \
                           ((isinstance(self._msg, str) and \
                             self._msg[0:300]) or\
                            self._msg)))

    msg_class = property(lambda x: _Message.CLS_ASSERT, None, None,
                         _Message.msg_class.__doc__)
    assertername = property(lambda x: x._assertername, setAsserterName, None,
                            "The key that signs this assertion, who's owner "\
                            "is declaring the assertion to\nbe true.")
    starttime = property(lambda x: x._starttime, setStartTime, None,
                         "The time at which the assertion starts being true.")
    expiretime = property(lambda x: x._expiretime, setExpireTime, None,
                         "The time at which the assertion stops being true.")
    msg = property(lambda x: x._msg, setMessage, None,
                   "The message who's truth is being asserted.")
