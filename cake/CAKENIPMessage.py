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

__version__ = '$Rev$'
__date__ = '$Date$'
__author__ = '$Author$'
__verinfo__ = {
    'URL': '$URL$',
    'Id': '$Id$'
    }

from cake.AssertionMessage import AssertionMessage as _AssertionMessage
from cake.UnicastBody import UnicastBody as _UnicastBody

# The key  (key)
# The key's location  (key)
# Trust information about a key  (key, any | <list of possible signing keys>)
# Human readable name information about a key (key, any | <list of possible signing keys>)
# Assertions the key has signed (key, any | <list of assertion types>)
# Other assertions about the key (key, any | <list of assertion types>, any | <list of possible signing keys>)

class CAKENIPRequest(object):
    __slots__ = ('_keyname', '_reqtype', '_asserttypes',
                 '_relevantkeys', '_maxresponsesize', '__weakref__')

    def __init__(self, keyname, bykey, asserttypes = (), relevantkeys = (),
                 maxresponsesize = 1024L * 1024L):
        self.keyname = keyname
        self.bykey = bykey
        self.maxresponsesize = maxresponsesize
        self.asserttypes = asserttypes
        self.relevantkeys = relevantkeys

    def setKeyname(self, keyname):
        if (not isinstance(keyname, str)) or (len(keyname) != 32):
            raise TypeError('keyname must be a 32 character string')
        self._keyname = keyname
    def setByKey(self, bykey):
        self._reqtype = (bykey and True) or False
    def setMaxResponseSize(self, maxresponsesize):
        if (not isinstance(maxresponsesize, int)) and \
           (not isinstance(maxresponsesize, long)):
            raise TypeError('maxresponsesize must be an integral type')
        self._maxresponsesize = maxresponsesize
    def setAssertTypes(self, asserttypes):
        theerror = TypeError('asserttypes must be a sequence of integers >= 0')
        try:
            iter(asserttypes)
        except TypeError, e:
            raise theerror
        asserttypes = tuple(asserttypes)
        for a in asserttypes:
            if ((not isinstance(a, int)) and \
                (not isinstance(a, long))) or (a < 0):
                raise theerror
        self._asserttypes = asserttypes
    def setRelevantKeys(self, relevantkeys):
        theerror = TypeError('relevantkeys must be a sequence of 32 byte strings.')
        try:
            iter(relevantkeys)
        except TypeError, e:
            raise theerror
        relevantkeys = tuple(relevantkeys)
        for r in relevantkeys:
            if (not isinstance(r, str)) or (len(r) != 32):
                raise theerror
        self._relevantkeys = relevantkeys
    maxresponsesize = property(lambda x: x._maxresponsesize, setMaxResponseSize,
                               None,
                               "The maximum number of bytes you're willing to "\
                               "accept in a response.")
    keyname = property(lambda x: x._keyname, setKeyname, None,
                       "The key you want information about, or signed by.")
    bykey = property(lambda x: x._reqtype, setByKey, None,
                     "Is this a request for information signed by the key?")
    aboutkey = property(lambda x: not x._reqtype,
                        lambda x, v: x.setByKey(not v), None,
                        "Is this a request for information about the key?")
    asserttypes = property(lambda x: x._asserttypes, setAssertTypes, None,
                           """What assertion types are we interested in?
An empty list means any assertion type is requested and/or acceptable.""")
    relevantkeys = property(lambda x: x._relevantkeys, setRelevantKeys, None,
                            """If self.bykey
   This is which keys, signed by keyname, you are interested in information
   about.  If empty, this means any key, or even information that's not
   about a key at all.
else
   This is which keys are acceptable signing keys for information about
   keyname.  If empty, this means any key at all.""")

class CAKENIPMessage(_UnicastBody):
    __slots__ = ( '_questions', '_publicanswers', '_privateanswers' )
    def __init__(self, questions = (), publicanswers = (), privateanswers = ()):
        self.questions = questions
        self.publicanswers = publicanswers
        self.privateanswers = privateanswers
    def getUnicastType(self):
        return 0L
    def setQuestions(self, questions):
        try:
            questions = tuple(questions)
            for q in questions:
                if not isinstance(q, CAKENIPRequest):
                    raise TypeError()
        except TypeError, e:
            raise TypeError('questions must be a sequence of CAKENIPRequest '\
                            'objects')
        self._questions = questions
    def setPublicAnswers(self, answers):
        self._publicanswers = self._checkAnswers(answers)
    def setPrivateAnswers(self, answers):
        self._privateanswers = self._checkAnswers(answers)
    def _checkAnswers(self, answers):
        try:
            answers = tuple(answers)
            for a in answers:
                if not isinstance(a, _AssertionMessage):
                    raise TypeError()
        except TypeError, e:
            raise TypeError('answers must be a sequence of AssertionMessage '\
                            'objects')
        return answers

    questions = property(lambda x: x._questions, setQuestions, None,
                         "The sequence of questions are being asked in this message.\nEach question is a CAKENIPRequest object.")
    publicanswers = property(lambda x: x._publicanswers, setPublicAnswers, None,
                             "A sequence of assertions that may answer questions that've been previously\nsent.\nThese answers may be freely shared.")
    privateanswers = property(lambda x: x._privateanswers, setPrivateAnswers,
                              None, "A sequence of assertions that may answer questions that've been previously\nsent.\nThe sender requests that these answers not be shared with any but the\nrecipient.")
