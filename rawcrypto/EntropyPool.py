__version__ = {
    'Rev': '$Rev$',
    'Date': '$Date$',
    'Author': '$Author$',
    'URL': '$URL$',
    'Id': '$Id$'
    }

import sha2_256

class InfiniteString:
    __slots__ = ('hash', 'entropy', 'count', 'uncondensed')
    def __init__(self):
        self.hash = sha2_256.new()
        self.entropy = []
        self.count = 0
        self.uncondensed = 0
    def addEntropy(self, entropy):
        s = str(entropy)
        if len(s) > 0:
            self.count += len(s)
            self.uncondensed += len(s)
            self.entropy.append(s)
    def condense(self):
        if len(self.entropy) > 0:
            self.hash.update(''.join(self.entropy))
        self.entropy = []
        self.uncondensed = 0
    def uncondensedLength(self):
        return self.uncondensed
    def __len__(self):
        return self.count
    def getEntropy(self):
        self.condense()
        entropy = self.hash.digest()
        self.count = 0
        return entropy

_numpools = 24
_entropy_pools = map(lambda x: InfiniteString(), xrange(0, _numpools))
_pool_counter = 0
_total_entropy = 0

import time

def addEntropy(source, counter, entropy):
    global _total_entropy
    counter = counter % _numpools
    _entropy_pools[counter].addEntropy(long(time.time() * 1000000))
    _entropy_pools[counter].addEntropy(id(source))
    _entropy_pools[counter].addEntropy(entropy)
    _entropy_pools[counter].condense()
    _total_entropy += len(str(entropy))

def entropyEstimate():
    return min(_total_entropy / _numpools, len(_entropy_pools[0]))

def getSeed(size = sha2_256.digestsize):
    global _pool_counter
    global _total_entropy
    curcount = _pool_counter
    _pool_counter = (_pool_counter + 1) % 2**(_numpools - 1)
    used_pool = 0
    while curcount & 0x01:
        curcount >>= 1
        used_pool += 1
    assert used_pool < _numpools
    _total_entropy = 0
    result = _entropy_pools[used_pool].getEntropy()
    if len(result) < size:
        result2 = getSeed(size - len(result))
        result = result + result2
    if len(result) > size:
        discard = result[size:]
        result = result[0:size]
        addEntropy(getSeed, _pool_counter, discard)
    return result
