__version__ = {
    'Rev': '$Rev$',
    'Date': '$Date$',
    'Author': '$Author$',
    'URL': '$URL$',
    'Id': '$Id$'
    }

from pract_crypto import AES_CTR

class CTRModeAES:
    __slots__ = ('aesctr', 'buf', 'counter')

    def __init__(self, key = None, ctrbase = None):
        self.aesctr = AES_CTR()
        self.buf = ''
        if key:
            self.setKey(key, ctrbase)

    def setKey(self, key, ctrbase):
        self.aesctr.setKey(key)
        self.aesctr.setCounterInitial(ctrbase)
        self.counter = 0L
        self._setAESCounter()

    def _setAESCounter(self):
        blocknum = self.counter >> 4
        self.aesctr.setCounterUpper((blocknum >> 64) & 0xffffffffffffffffL)
        self.aesctr.setCounterLower(blocknum & 0xffffffffffffffffL)
        bytenum = self.counter & 0x0f
        self.buf = self.aesctr.getBlocks(32)[bytenum:]

    def getByteNumber(self):
        return self.counter

    def setByteNumber(self, ctrval):
        assert ctrval < (1L << 132)
        self.counter = ctrval
        self._setAESCounter()

    def encryptBytes(self, bytes):
        blen = len(bytes)
        if blen <= 0:
            return ''
        buf = self.buf
        if (blen + 16) > len(buf):
            newbytes = 512 + (blen - len(buf))
            buf += self.aesctr.getBlocks(newbytes // 16)
        assert len(buf) >= blen
        code = buf[0:blen]
        self.buf = buf[blen:]
        self.counter += blen
        return ''.join(map(lambda x, y: chr(ord(x) ^ ord(y)), bytes, code))

    def decryptBytes(self, bytes):
        return self.encryptBytes(bytes)
