#ifndef _EHCRYPT_SHA2_512_H_  // -*-c++-*-

#define _EHCRYPT_SHA2_512_H_

#ifdef __GNUG__
#  pragma interface
#endif

/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#include "cryptotypes.h"
#include <stdint.h>
#include <cstddef>

namespace eh {
namespace pract_crypto {

class SHA2_512
{
 public:
   SHA2_512();
   SHA2_512(const uint8_t *data, ::std::size_t len);
   ~SHA2_512() {  }

   void update(const uint8_t *data, ::std::size_t len);
   const octet_string getDigest() const;
   const octet_string getHexDigest() const;

   ::std::size_t digestSize() const { return 64; }

 private:
   // Yes, this is ugly.
   union storage_t {
      uint64_t align;
      uint8_t data[sizeof(uint64_t) * 8 +
                   sizeof(uint64_t) * 2 +
                   sizeof(uint8_t) * 128 +
                   8];
   } storage;
};

} // namespace pract_crypto
} // namespace eh

#endif
