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

from pract_crypto import PRNG
from pract_crypto import AES_CTR
from longconvert import packl as _packl

class Fortuna(PRNG):
    from time import time
    def __init__(self, entropy_source = None):
        PRNG.__init__(self)
        self.aes = AES_CTR()
        self.entropy_source = entropy_source
        self.last_seed = Fortuna.time()
    def seedSize(self):
        return 32
    def seed(self, seed):
        if len(seed) != 32:
            raise ValueError("seed must be exactly 32 bytes long.")
        self.aes.setKey(seed)
    def getRandomOctets(self, num_octets):
        if (num_octets <= 0):
            raise ValueError("num_octets must be greater than 0.")
        if (num_octets > 2**20):
            num_octets = 2**20
        numblocks = (((num_octets % 16) != 0) and 3) or 2
        numblocks += num_octets / 16
        result = self.aes.getBlocks(numblocks)
        newseed = result[num_octets:]
        result = result[:num_octets]
        if self.entropy_source and \
           (self.entropy_source.entropyEstimate() > 32) and \
           ((Fortuna.time() - self.last_seed) >= 0.1):
            newseed = self.entropy_source.getSeed(32)
            self.last_seed = Fortuna.time()
        self.seed(newseed[0:32])
        return ''.join(result)
    def setEntropySource(self, entropy_source):
        self.entropy_source = entropy_source
    def getEntropySource(sef):
        return self.entropy_source

class Fortuna_slow(PRNG):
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
        self.aes.setKey(seed)
    def __getblocks(self, numblocks):
        blocks = [None for i in xrange(0, numblocks)]
        counter = self.counter
        for i in xrange(0, numblocks):
            enc_counter = self.aes.encryptBlock(_packl(counter, 16))
            blocks[i] = enc_counter
            counter += 1
        self.counter = counter
        return ''.join(blocks)
    def getRandomOctets(self, num_octets):
        if (num_octets <= 0):
            raise ValueError("num_octets must be greater than 0.")
        if (num_octets > 2**20):
            num_octets = 2**20
        numblocks = (((num_octets % 16) != 0) and 3) or 2
        numblocks += num_octets / 16
        result = self.__getblocks(numblocks)
        newseed = result[num_octets:]
        result = result[:num_octets]
        if self.entropy_source and \
           (self.entropy_source.entropyEstimate() > 32) and \
           ((Fortuna.time() - self.last_seed) >= 0.1):
            newseed = self.entropy_source.getSeed(32)
            self.last_seed = Fortuna.time()
        self.seed(newseed[0:32])
        return ''.join(result)
    def setEntropySource(self, entropy_source):
        self.entropy_source = entropy_source
    def getEntropySource(sef):
        return self.entropy_source
