# $Id$
# $URL$

blocksize = 1
digest_size = digestsize = 64

class sha2_512:
    from pract_crypto import SHA2_512 as __SHA2_512
    def __init__(self, *args):
        self.blocksize = blocksize
        self.digest_size = digest_size
        self.digestsize = digestsize
        if len(args) > 1:
            raise TypeError("sha2_512() takes at most 1 argument (%d given)" %
                            len(args))
        if (len(args) == 0) or (args[0].__class__ is ''.__class__):
            self.this = self.__SHA2_512()
            if len(args) > 0:
                self.this.update(args[0])
        elif isinstance(args[0], self.__class__):
            self.this = self.__SHA2_512(args[0].this)
        else:
            raise TypeError("Any argument to sha2_512() must be a string")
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
    return apply(sha2_512, args)
