// $Id$
// $URL$

// The scripting language interface spec file for the ::eh::pract_crypto
// namespace.
%module pract_crypto
%{
#include "RawRSAPublic.h"
#include "RawRSAPrivate.h"
#include "SHA2_256.h"
#include "SHA2_384.h"
#include "SHA2_512.h"

// Import all of the types used in the interface into the global namespace of
// this translation unit.
using ::eh::pract_crypto::RawRSAPrivate;
using ::eh::pract_crypto::RawRSAPublic;
using ::eh::pract_crypto::octet_string;
using ::eh::pract_crypto::SHA2_256;
using ::eh::pract_crypto::SHA2_384;
using ::eh::pract_crypto::SHA2_512;
%}

#define VERSION "$Id$\n$URL$"

%include typemaps.i
%include octet_string.i

%typemap(out) RawRSAPublic * {
   $result = SWIG_NewPointerObj((void *) $1, SWIGTYPE_p_RawRSAPublic, 1);
}

%typemap(out) RawRSAPrivate * {
   $result = SWIG_NewPointerObj((void *) $1, SWIGTYPE_p_RawRSAPrivate, 1);
}

%typemap(in) (const uint8_t *, size_t len) {
    $1 = reinterpret_cast<uint8_t *>(PyString_AsString($input));
    $2 = PyString_Size($input);
};

class RawRSAPrivate
{
 public:
   RawRSAPrivate(const_oct_ref p, const_oct_ref q);
   virtual ~RawRSAPrivate();

   unsigned int keyBits() const {
      return keybits_;
   }
   const octet_string getP() const;
   const octet_string getQ() const;
   const octet_string getN() const;
   const octet_string getSignD() const;
   const octet_string getDecryptD() const;

   const octet_string createSignature(const_oct_ref signed_data) const;
   const octet_string decryptData(const_oct_ref data) const;

   //! Create the public key associated with this private key.
   RawRSAPublic *newPublic() const;

   //! Create a new private key from a source of random numbers.
   static RawRSAPrivate *newRandomKey();
};

class RawRSAPublic
{
 public:
   //! Construct one from a string of digits that's supposedly the product of two large primes.
   explicit RawRSAPublic(const_oct_ref n);
   //! virtual destructor just in case we're a base class.
   virtual ~RawRSAPublic();

   unsigned int keyBits() const {
      return keybits_;
   }
   const octet_string getN() const;
   unsigned long int getSignE() const {
      return 3U;
   }
   unsigned long int getEncryptE() const {
      return 5U;
   }

   const octet_string decryptSignature(const_oct_ref signature) const;
   const octet_string encryptData(const_oct_ref data) const;
};

class SHA2_256
{
 public:
   SHA2_256();
   SHA2_256(const SHA2_256 &rhs);
   ~SHA2_256() {  }

   void update(const uint8_t *, size_t len);
   const octet_string getDigest() const;
   const octet_string getHexDigest() const;

   size_t digestSize() const { return 32; }
};

class SHA2_384
{
 public:
   SHA2_384();
   SHA2_384(const SHA2_384 &rhs);
   ~SHA2_384() {  }

   void update(const uint8_t *, size_t len);
   const octet_string getDigest() const;
   const octet_string getHexDigest() const;

   size_t digestSize() const { return 32; }
};

class SHA2_512
{
 public:
   SHA2_512();
   SHA2_512(const SHA2_512 &rhs);
   ~SHA2_512() {  }

   void update(const uint8_t *, size_t len);
   const octet_string getDigest() const;
   const octet_string getHexDigest() const;

   size_t digestSize() const { return 32; }
};
