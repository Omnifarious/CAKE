from distutils.core import setup, Extension

setup(name="_pract_crypto", version="1.0",
      ext_modules=[Extension("rawcrypto._pract_crypto", ["SHA2_512.cpp", "SHA2_384.cpp", "SHA2_256.cpp", "GMPInteger.cpp", "RawRSAPrivate.cpp", "RawRSAPublic.cpp", "namespacedocs.cpp", "PRNG.cpp", "AES256.cpp", "AES_CTR.cpp", "gladman-aes/aescrypt.c", "gladman-aes/aeskey.c", "gladman-aes/aestab.c", "pract_crypto_wrap.cxx", "sha2.c"],
                             include_dirs=["/sw/include"],
                             libraries=["swigpy", "gmp"],
                             define_macros=[('BYTE_ORDER', 'BIG_ENDIAN')])])
