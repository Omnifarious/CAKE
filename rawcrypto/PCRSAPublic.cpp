/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#ifdef __GNUG__
#  pragma implementation "PCRSAPublic.h"
#endif

#include "PCRSAPublic.h"
#include "PCPRNG.h"
#include "GMPInteger.h"

namespace eh {
namespace pract_crypto {

using gmp::Integer;

#ifndef DOXYGEN_SHOULD_SKIP_THIS
class RSAPublicKey::Impl
{
 public:
   Integer n_;
};
#endif

namespace {
inline void toInteger(Integer &n, const octet_string &str)
{
   if(  str.size() <= 0  ){
      mpz_set_ui(n.n(), 0U);
   } else {
      mpz_import(n.n(), str.size(), 1, 1, 0, 0, str.data());
   }
}

const octet_string to_octet_string(Integer &n)
{
   octet_string ret;
   if(  mpz_cmp_ui(n.n(), 0) != 0  ){
      char *tmp = 0;
      size_t count = mpz_sizeinbase(n.n(), 16);
      count = (count / 2) + (count % 2);
      try {
         tmp = new char[count];
         size_t outcount = 0;
         mpz_export(tmp, &outcount, 1, 1, 0, 0, n.n());
         assert(outcount == count);
         ret = ::std::string(tmp, tmp + outcount);
         delete[] tmp;
         tmp = 0;
      } catch(  ...  ){
         delete[] tmp;
         tmp = 0;
      }
   }
   return ret;
}
}  // anonymous namespace

RSAPublicKey::RSAPublicKey(const octet_string &n)
     : keybits_(0), pimpl_(new Impl)
{
   toInteger(pimpl_->n_, n);
   keybits_ = mpz_sizeinbase(pimpl_->n_.n(), 2);
}

RSAPublicKey::~RSAPublicKey()
{
   delete pimpl_;
   const_cast<Impl *&>(pimpl_) = 0;
}

void RSAPublicKey::createSymmetricKey(unsigned int bits,
                                      octet_string &key,
                                      octet_string &encrypted_key) const
{
   assert(bits < keybits_);
}

} // namespace pract_crypto
} // namespace eh
