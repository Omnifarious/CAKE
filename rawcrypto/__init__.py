_version = """$Id$
$URL$"""

from pract_crypto import RawRSAPublic
from pract_crypto import RawRSAPrivate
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
