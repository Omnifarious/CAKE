/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#ifdef __GNUG__
#  pragma implementation "SHA2_384.h"
#endif

#include "SHA2_384.h"
#include "CompileTimeAssert.h"
#include "sha2.h"
#include <cstddef>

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
   STATIC_CHECK(sizeof(::SHA384_CTX) <= sizeof(storage.data),
                storage_union_is_too_small);
   STATIC_CHECK(offsetof(storage_t, align) == offsetof(storage_t, data[0]),
                alignment_must_be_the_same);
   ::SHA384_Init(as_CTX(storage.data));
}

SHA2_384::SHA2_384(const uint8_t *data, size_t len)
{
   STATIC_CHECK(sizeof(::SHA384_CTX) <= sizeof(storage.data),
                storage_union_is_too_small);
   STATIC_CHECK(offsetof(storage_t, align) == offsetof(storage_t, data[0]),
                alignment_must_be_the_same);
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
   ::SHA384_CTX context(*(reinterpret_cast<const ::SHA384_CTX *>(storage.data)));
   SHA384_Final(result, &context);
   return octet_string(result, result + SHA384_DIGEST_LENGTH);
}

const octet_string SHA2_384::getHexDigest() const
{
   char result[SHA384_DIGEST_STRING_LENGTH];
   ::SHA384_CTX context(*(reinterpret_cast<const ::SHA384_CTX *>(storage.data)));
   SHA384_End(&context, result);
   return octet_string(result, result + SHA384_DIGEST_STRING_LENGTH - 1);
}

} // namespace pract_crypto
} // namespace eh
