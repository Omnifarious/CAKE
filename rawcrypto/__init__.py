__version__ = {
    'Rev': '$Rev$',
    'Date': '$Date$',
    'Author': '$Author$',
    'URL': '$URL$',
    'Id': '$Id$'
    }

from pubkey import PublicKey
from pubkey import PrivateKey
from rsapubkey import PublicKey as RSAPublicKey
from rsapubkey import PrivateKey as RSAPrivateKey
import sechashes
from hmac import hmac
from CTRMode import CTRModeAES
import devrandom
from Fortuna import Fortuna
prng = Fortuna(devrandom)
prng.seed(devrandom.getSeed(32))
del devrandom

def importhashes(moddict):
    moddict.update(sechashes.hashdict)

importhashes(importhashes.func_globals)
del importhashes
