__version__ = {
    'Rev': '$Rev$',
    'Date': '$Date$',
    'Author': '$Author$',
    'URL': '$URL$',
    'Id': '$Id$'
    }

from pract_crypto import SHA2_256 as _SHA2_256

blocksize = 1
digest_size = digestsize = _SHA2_256().digestSize()
internal_blocksize = 64

class sha2_256:
    blocksize = 1
    digest_size = _SHA2_256().digestSize()
    digestsize = _SHA2_256().digestSize()
    internal_blocksize = 64
    def __init__(self, *args):
        self.blocksize = blocksize
        self.digest_size = digest_size
        self.digestsize = digestsize
        self.internal_blocksize = internal_blocksize
        if len(args) > 1:
            raise TypeError("sha2_256() takes at most 1 argument (%d given)" %
                            len(args))
        if (len(args) == 0) or (args[0].__class__ is ''.__class__):
            self.this = _SHA2_256()
            if len(args) > 0:
                self.this.update(args[0])
        elif isinstance(args[0], self.__class__):
            self.this = _SHA2_256(args[0].this)
        else:
            raise TypeError("Any argument to sha2_256() must be a string")
    def copy(self):
        return self.__class__(self)
    def digest(self):
        return self.this.getDigest()
    def hexdigest(self):
        return self.this.getHexDigest()
    def update(self, s):
        if not (s.__class__ is ''.__class__):
            raise TypeError("update() argument 1 must be a string")
        self.this.update(s)

def new(*args):
    return apply(sha2_256, args)
