# $Id$
# $URL$

import sys
import os.path
cryptopy = os.path.abspath('cryptopy')
if not (cryptopy in sys.path):
    sys.path[1:1] = [cryptopy]
del sys
del os
del cryptopy

def long_to_bin(lnum, pad):
    l = []
    while lnum > 0:
        l.append(chr(lnum & 0xff))
        lnum >>= 8
    if (len(l) == 0) or ((len(l) % pad) != 0):
        l.extend(list('\0' * (pad - len(l) % pad)))
    l.reverse()
    return ''.join(l)

def bin_to_long(s):
    l = 0L
    for c in s:
        l <<= 8
        l |= ord(c)
    return l

from pract_crypto import PRNG

class Fortuna(PRNG):
    import crypto.cipher.aes as aes
    from time import time
    def __init__(self, entropy_source = None):
        PRNG.__init__(self)
        self.counter = 0L
        self.aes = Fortuna.aes.AES(keySize=32)
        self.entropy_source = entropy_source
        self.last_seed = Fortuna.time()
        self.aes.setKey('\0'*32)
    def seedSize(self):
        return 32
    def seed(self, seed):
        if len(seed) != 32:
            raise ValueError("seed must be exactly 32 bytes long.")
    def __next16(self):
        enc_counter = self.aes.encryptBlock(long_to_bin(self.counter, 16))
        self.counter += 1
        return enc_counter
    def getRandomOctets(self, num_octets):
        if (num_octets < 0):
            raise ValueError("num_octets must be positive.")
        if (num_octets > 2**20):
            num_octets = 2**20
        result = []
        while num_octets > 0:
            result.extend(list(self.__next16()))
            num_octets -= 16
        if num_octets < 0:
            newseed = result[num_octets:]
            result[num_octets:] = []
        else:
            newseed = []
        if self.entropy_source and \
           (self.entropy_source.entropyEstimate() > 32) and \
           ((Fortuna.time() - self.last_seed) >= 0.1):
            newseed = self.entropy_source.getSeed(32)
            self.last_seed = Fortuna.time()
        else:
            newseed.extend(list(self.__next16()))
            newseed.extend(list(self.__next16()))
        self.seed(newseed[0:32])
        return ''.join(result)
    def setEntropySource(self, entropy_source):
        self.entropy_source = entropy_source
    def getEntropySource(sef):
        return self.entropy_source
