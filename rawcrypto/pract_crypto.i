// CAKE - Key Addressed Crypto Encapsulation reference protocol implementation
// Copyright (C) 2003  Eric M. Hopper  <hopper@omnifarious.org>
//
// This program is free software; you can redistribute it and/or modify it under
// the terms of the GNU General Public License as published by the Free Software
// Foundation; either version 2 of the License, or (at your option) any later
// version.
//
// This program is distributed in the hope that it will be useful, but WITHOUT
// ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
// FOR A PARTICULAR PURPOSE.  See the GNU General Public License for more
// details.
//
// You should have received a copy of the GNU General Public License along with
// this program; if not, write to the Free Software Foundation, Inc., 59 Temple
// Place, Suite 330, Boston, MA 02111-1307 USA

// $Id$
// $URL$

// The scripting language interface spec file for the ::eh::pract_crypto
// namespace.
%module(directors="1") pract_crypto
%{
#include "RawRSAPublic.h"
#include "RawRSAPrivate.h"
#include "SHA2_256.h"
#include "SHA2_384.h"
#include "SHA2_512.h"
#include "PRNG.h"
#include "AES_CTR.h"

// Import all of the types used in the interface into the global namespace of
// this translation unit.
using ::eh::pract_crypto::RawRSAPrivate;
using ::eh::pract_crypto::RawRSAPublic;
using ::eh::pract_crypto::octet_string;
using ::eh::pract_crypto::SHA2_256;
using ::eh::pract_crypto::SHA2_384;
using ::eh::pract_crypto::SHA2_512;
using ::eh::pract_crypto::PRNG;
using ::eh::pract_crypto::AES_CTR;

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

%typemap(in) uint64_t {
   $1 = PyLong_AsUnsignedLongLong($input);
}

%typemap(out) uint64_t {
   $result = PyLong_FromUnsignedLongLong($1);
}

class RawRSAPrivate
{
 public:
   RawRSAPrivate(const octet_string &p, const octet_string &q);
   virtual ~RawRSAPrivate();

   unsigned int keyBits() const {
      return keybits_;
   }
   const octet_string getP() const;
   const octet_string getQ() const;
   const octet_string getN() const;
   const octet_string getSignD() const;
   const octet_string getDecryptD() const;

   const octet_string createSignature(const octet_string &signed_data) const;
   const octet_string decryptData(const octet_string &data) const;

   //! Create the public key associated with this private key.
   RawRSAPublic *newPublic() const;

   //! Create a new private key from a source of random numbers.
   static RawRSAPrivate *newRandomKey(PRNG &prng);
};

class RawRSAPublic
{
 public:
   //! Construct one from a string of digits that's supposedly the product of two large primes.
   explicit RawRSAPublic(const octet_string &n);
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

   const octet_string decryptSignature(const octet_string &signature) const;
   const octet_string encryptData(const octet_string &data) const;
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

%feature("director") PRNG;
%ignore PRNG::PRNG;
class PRNG
{
 public:
   virtual ~PRNG() {}

   virtual ::std::size_t seedSize() const;// = 0;
   virtual void seed(const octet_string &theseed);// = 0;

   virtual ::std::size_t completeSeedSize() const;
   virtual void completeSeed(const octet_string &theseed);

   virtual const octet_string getRandomOctets(::std::size_t num_octets);// = 0;
};

class AES_CTR
{
 public:
   AES_CTR();

   void setKey(const octet_string &key);

   void setCounterInitial(const octet_string &ctr_start);
   void setCounterUpper(uint64_t upper_half);
   void setCounterLower(uint64_t lower_half);
   uint64_t getCounterUpper() const;
   uint64_t getCounterLower() const;

   const octet_string getBlocks(unsigned int n);
};
