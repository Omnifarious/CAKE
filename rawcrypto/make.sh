nongencpp="SHA2_512.cpp SHA2_384.cpp SHA2_256.cpp GMPInteger.cpp \
           RawRSAPrivate.cpp RawRSAPublic.cpp namespacedocs.cpp PRNG.cpp \
           AES256.cpp AES_CTR.cpp"
nongenc="gladman-aes/aescrypt.c gladman-aes/aeskey.c gladman-aes/aestab.c"

for file in $nongencpp; do
   ccache g++ -pipe -march=athlon-xp -O2 -fPIC -Wall -I /usr/include/python2.2 -c "$file"
done
for file in $nongenc; do
   ccache gcc -pipe -march=athlon-xp -O2 -fPIC -Wall -I /usr/include/python2.2 -c "$file"
done
swig -c++ -python pract_crypto.i
ccache g++ -pipe -march=athlon-xp -O2 -fPIC -I /usr/include/python2.2 -c pract_crypto_wrap.cxx
ccache gcc -pipe -march=athlon-xp -O2 -fPIC -Wall -c sha2.c
g++ -shared SHA2_512.o SHA2_384.o SHA2_256.o GMPInteger.o RawRSAPrivate.o RawRSAPublic.o namespacedocs.o PRNG.o AES256.o AES_CTR.o pract_crypto_wrap.o sha2.o aescrypt.o aeskey.o aestab.o -o _pract_crypto.so -lgmp
