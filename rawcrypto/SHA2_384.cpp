/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#include "SHA2_384.h"
#include "sha2.h"
#include <cassert>
#include <string.h>

namespace eh {
namespace pract_crypto {

namespace {
inline ::SHA384_CTX *as_CTX(uint8_t *data)
{
   return reinterpret_cast< ::SHA384_CTX *>(data);
}
}

using ::std::size_t;

SHA2_384::SHA2_384()
{
   assert(sizeof(::SHA384_CTX) <= sizeof(storage.data));
   ::SHA384_Init(as_CTX(storage.data));
}

SHA2_384::SHA2_384(const uint8_t *data, size_t len)
{
   assert(sizeof(::SHA384_CTX) <= sizeof(storage.data));
   ::SHA384_Init(as_CTX(storage.data));
   SHA384_Update(as_CTX(storage.data), data, len);
}

void SHA2_384::update(const uint8_t *data, size_t len)
{
   SHA384_Update(as_CTX(storage.data), data, len);
}

const octet_string SHA2_384::getDigest() const
{
   uint8_t result[SHA384_DIGEST_LENGTH];
   ::SHA384_CTX context;
   ::std::memcpy(&context, storage.data, sizeof(::SHA384_CTX));
   SHA384_Final(result, &context);
   return octet_string(result, result + SHA384_DIGEST_LENGTH);
}

const octet_string SHA2_384::getHexDigest() const
{
   char result[SHA384_DIGEST_STRING_LENGTH];
   ::SHA384_CTX context;
   ::std::memcpy(&context, storage.data, sizeof(::SHA384_CTX));
   SHA384_End(&context, result);
   return octet_string(result, result + SHA384_DIGEST_STRING_LENGTH - 1);
}

} // namespace pract_crypto
} // namespace eh
