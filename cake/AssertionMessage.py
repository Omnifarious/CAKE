__version__ = {
    'Rev': '$Rev$',
    'Date': '$Date$',
    'Author': '$Author$',
    'URL': '$URL$',
    'Id': '$Id$'
    }

from Message import Message as _Message

class AssertionMessage(_Message):
    """A message that's for anybody who gets it.  The message represents an
assertion signed by one or more keys.""""
