__version__ = {
    'Rev': '$Rev$',
    'Date': '$Date$',
    'Author': '$Author$',
    'URL': '$URL$',
    'Id': '$Id$'
    }

import rfc3548

class CryptographyError(RuntimeError):
    "Something failed for reasons related to cryptography."
    def __init__(self, msg = None):
        RuntimeError.__init__(self, (msg or CryptographyError.__doc__))

class SignatureError(CryptographyError):
    "A signature validated incorrectly."
    def __init__(self, msg = None):
        CryptographyError.__init__(self, (msg or SignatureError.__doc__))

class VerificatinError(CryptographyError):
    "A message has a bad HMAC."
    def __init__(self, msg = None):
        CryptographyError.__init__(self, (msg or VerificatinError.__doc__))

class BadKeyError(KeyError):
    "Unable to find a key."
    def __init__(self, keyid, msg = None):
        asckeyid = rfc3548.b2a_base32(keyid)
        if msg:
            KeyError.__init__(self, asckeyid, msg)
        else:
            KeyError.__init__(self, asckeyid)

class BadPublicKeyError(BadKeyError):
    "Unable to find a public key."
    def __init__(self, keyid, msg = None):
        BadKeyError.__init__(self, keyid, msg)

class BadPrivateKeyError(BadKeyError):
    "Unable to find a private key."
    def __init__(self, keyid, msg = None):
        BadKeyError.__init__(self, keyid, msg)
