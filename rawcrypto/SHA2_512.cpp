/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#ifdef __GNUG__
#  pragma implementation "SHA2_512.h"
#endif

#include "SHA2_512.h"
#include "CompileTimeAssert.h"
#include "sha2.h"
#include <cstddef>

namespace eh {
namespace pract_crypto {

namespace {
inline ::SHA512_CTX *as_CTX(uint8_t *data)
{
   return reinterpret_cast< ::SHA512_CTX *>(data);
}
}

using ::std::size_t;

SHA2_512::SHA2_512()
{
   STATIC_CHECK(sizeof(::SHA512_CTX) <= sizeof(storage.data),
                storage_union_is_too_small);
   STATIC_CHECK(offsetof(storage_t, align) == offsetof(storage_t, data[0]),
                alignment_must_be_the_same);
   ::SHA512_Init(as_CTX(storage.data));
}

SHA2_512::SHA2_512(const uint8_t *data, size_t len)
{
   STATIC_CHECK(sizeof(::SHA512_CTX) <= sizeof(storage.data),
                storage_union_is_too_small);
   STATIC_CHECK(offsetof(storage_t, align) == offsetof(storage_t, data[0]),
                alignment_must_be_the_same);
   ::SHA512_Init(as_CTX(storage.data));
   SHA512_Update(as_CTX(storage.data), data, len);
}

void SHA2_512::update(const uint8_t *data, size_t len)
{
   SHA512_Update(as_CTX(storage.data), data, len);
}

const octet_string SHA2_512::getDigest() const
{
   uint8_t result[SHA512_DIGEST_LENGTH];
   ::SHA512_CTX context(*(reinterpret_cast<const ::SHA512_CTX *>(storage.data)));
   SHA512_Final(result, &context);
   return octet_string(result, result + SHA512_DIGEST_LENGTH);
}

const octet_string SHA2_512::getHexDigest() const
{
   char result[SHA512_DIGEST_STRING_LENGTH];
   ::SHA512_CTX context(*(reinterpret_cast<const ::SHA512_CTX *>(storage.data)));
   SHA512_End(&context, result);
   return octet_string(result, result + SHA512_DIGEST_STRING_LENGTH - 1);
}

} // namespace pract_crypto
} // namespace eh
