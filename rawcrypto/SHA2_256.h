#ifndef _EHCRYPT_SHA2_256_H_  // -*-c++-*-

#define _EHCRYPT_SHA2_256_H_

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

class SHA2_256
{
 public:
   SHA2_256();
   SHA2_256(const uint8_t *data, ::std::size_t len);
   ~SHA2_256() {  }

   void update(const uint8_t *data, ::std::size_t len);
   const octet_string getDigest() const;
   const octet_string getHexDigest() const;

   ::std::size_t digestSize() const { return 32; }

 private:
   // Yes, this is ugly.
   union storage_t {
      uint64_t align;
      uint8_t data[sizeof(uint32_t) * 8 +
                   sizeof(uint64_t) +
                   sizeof(uint8_t) * 64 +
                   8];
   } storage;
};

} // namespace pract_crypto
} // namespace eh

#endif
